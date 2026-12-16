/* Credential root wrapping.
 * v1: AES-256-GCM, key = PBKDF2-HMAC-SHA256(PIN hash, salt, 40k). No device key.
 * v2 (ATECC608B provisioned): key = HKDF(chip MAC(slot 5, PIN hash, salt) || PBKDF2 part).
 *     Every PIN guess needs the chip. Same root secret, so registered sites keep working.
 * Migration v1 -> v2 at the first successful PIN unlock after provisioning; v1 is erased
 * only after v2 opened on a LATER boot. Once v2 exists there is no fallback to v1. */
#include "fido_crypto.h"
#include <string.h>
#include <limits.h>
#include "nvs_flash.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_random.h"
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif
#include "mbedtls/md.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/gcm.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "esp_log.h"
#include "fk_secure.h"

/* PBKDF2 iterations deliberately versioned in the blob. Benchmark on actual
 * ESP32-S3, do not claim resistance to offline guessing of weak passphrases. */
#define ROOT_WRAP_ITERATIONS 40000u
#define ROOT_NS "fido_lab"
#define ROOT_KEY "root_enc_v1"
#define ROOT_KEY_V2 "root_enc_v2"
static const char *TAG_FC = "fido_crypto";
static bool s_v2_created_this_boot;
typedef struct {
    uint8_t version;
    uint8_t salt[16];
    uint8_t iv[12];
    uint8_t tag[16];
    uint8_t ciphertext[32];
} wrapped_root_t;
static uint8_t root[32];
static bool unlocked=false, configured=false;

/* Serialises access to the root/unlock/PIN state between the FIDO task and the
 * httpd (web admin) task. Recursive so nested calls from the same task are fine. */
static SemaphoreHandle_t s_state_mu;
static portMUX_TYPE s_state_mu_init = portMUX_INITIALIZER_UNLOCKED;
void fc_state_lock(void) {
    if (!s_state_mu) {
        SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
        portENTER_CRITICAL(&s_state_mu_init);
        if (!s_state_mu) { s_state_mu = fresh; fresh = NULL; }
        portEXIT_CRITICAL(&s_state_mu_init);
        if (fresh) vSemaphoreDelete(fresh);
    }
    if (s_state_mu) xSemaphoreTakeRecursive(s_state_mu, portMAX_DELAY);
}
void fc_state_unlock(void) {
    if (s_state_mu) xSemaphoreGiveRecursive(s_state_mu);
}
bool fc_state_lock_timeout(uint32_t ms) {
    if (!s_state_mu) {
        SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
        portENTER_CRITICAL(&s_state_mu_init);
        if (!s_state_mu) { s_state_mu = fresh; fresh = NULL; }
        portEXIT_CRITICAL(&s_state_mu_init);
        if (fresh) vSemaphoreDelete(fresh);
    }
    return s_state_mu && xSemaphoreTakeRecursive(s_state_mu, pdMS_TO_TICKS(ms)) == pdTRUE;
}
void fc_random(uint8_t *data,size_t n){esp_fill_random(data,n);}
static bool hmac(const uint8_t *data,size_t len,uint8_t output[32]){
    const mbedtls_md_info_t *md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return unlocked && md && mbedtls_md_hmac(md,root,sizeof(root),data,len,output)==0;
}
bool fc_sha256(const uint8_t *data,size_t n,uint8_t out[32]){
    const mbedtls_md_info_t *md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md && mbedtls_md(md,data,n,out)==0;
}
static fc_progress_cb_t s_progress_cb;
static void *s_progress_ctx;
static TaskHandle_t s_progress_task;
void fc_set_progress_cb(fc_progress_cb_t cb, void *ctx) {
    s_progress_task = cb ? xTaskGetCurrentTaskHandle() : NULL;
    s_progress_ctx = ctx;
    s_progress_cb = cb;
}
/* PBKDF2-HMAC-SHA256 for exactly one 32-byte block, with a progress hook every
 * 1024 iterations. Same algorithm as mbedtls_pkcs5_pbkdf2_hmac_ext (RFC 8018). */
static bool pbkdf2_one_block(const uint8_t *pw, size_t pw_len, const uint8_t *salt, size_t salt_len,
                             unsigned iterations, uint8_t key[32], fc_progress_cb_t cb, void *cb_ctx) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md || iterations == 0) return false;
    static const uint8_t ctr[4] = {0, 0, 0, 1};
    uint8_t u[32], t[32];
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    bool ok = mbedtls_md_setup(&c, md, 1) == 0 &&
              mbedtls_md_hmac_starts(&c, pw, pw_len) == 0 &&
              mbedtls_md_hmac_update(&c, salt, salt_len) == 0 &&
              mbedtls_md_hmac_update(&c, ctr, sizeof(ctr)) == 0 &&
              mbedtls_md_hmac_finish(&c, u) == 0;
    if (ok) memcpy(t, u, sizeof(t));
    for (unsigned i = 1; ok && i < iterations; i++) {
        ok = mbedtls_md_hmac_reset(&c) == 0 &&
             mbedtls_md_hmac_update(&c, u, sizeof(u)) == 0 &&
             mbedtls_md_hmac_finish(&c, u) == 0;
        for (size_t j = 0; ok && j < sizeof(t); j++) t[j] ^= u[j];
        if (cb && (i & 1023u) == 0) cb(cb_ctx);
    }
    if (ok) memcpy(key, t, 32);
    mbedtls_md_free(&c);
    mbedtls_platform_zeroize(u, sizeof(u));
    mbedtls_platform_zeroize(t, sizeof(t));
    return ok;
}
static bool make_aes_key(const uint8_t pin_hash[16], const uint8_t salt[16], uint8_t key[32]) {
    fc_progress_cb_t cb = s_progress_cb;
    void *cb_ctx = s_progress_ctx;
    if (cb && s_progress_task != xTaskGetCurrentTaskHandle()) cb = NULL;
    if (cb) {
        /* One-time self-check: the chunked loop must match mbedTLS bit for bit,
         * otherwise fall back (a wrong key would look like a wrong PIN). */
        static int8_t s_chunked_ok; /* 0 unknown, 1 ok, -1 mismatch */
        if (s_chunked_ok == 0) {
            static const uint8_t tp[16] = "fidokey-selftst";
            static const uint8_t ts[16] = "pbkdf2-chunk-ok";
            uint8_t a[32] = {0}, b[32] = {0};
            bool ra = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, tp, 16, ts, 16, 2050, 32, a) == 0;
            bool rb = pbkdf2_one_block(tp, 16, ts, 16, 2050, b, NULL, NULL);
            s_chunked_ok = (ra && rb && memcmp(a, b, 32) == 0) ? 1 : -1;
            mbedtls_platform_zeroize(a, sizeof(a));
            mbedtls_platform_zeroize(b, sizeof(b));
        }
        if (s_chunked_ok > 0)
            return pbkdf2_one_block(pin_hash, 16, salt, 16, ROOT_WRAP_ITERATIONS, key, cb, cb_ctx);
    }
    return mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA256, pin_hash, 16, salt, 16,
        ROOT_WRAP_ITERATIONS, 32, key) == 0;
}
/* v2 key from the PBKDF2 part p and the chip part c. */
static bool v2_combine(const uint8_t c[32], const uint8_t p[32], const uint8_t salt[16], uint8_t key[32]) {
    uint8_t ikm[64];
    memcpy(ikm, c, 32);
    memcpy(ikm + 32, p, 32);
    static const char info[] = "fidokey root wrap v2";
    bool ok = fk_hkdf_sha256(salt, 16, ikm, sizeof(ikm), (const uint8_t *)info, sizeof(info) - 1, key);
    mbedtls_platform_zeroize(ikm, sizeof(ikm));
    return ok;
}
static bool derive_key(uint8_t ver, const uint8_t pin_hash[16], const uint8_t salt[16], uint8_t key[32]) {
    if (ver == 1) return make_aes_key(pin_hash, salt, key);
    if (ver != 2) return false;
    uint8_t c[32] = {0}, p[32] = {0};
    bool ok = fk_root_chip_part(salt, pin_hash, c);   /* chip first: no PBKDF2 if it fails */
    if (ok) ok = make_aes_key(pin_hash, salt, p);
    if (ok) ok = v2_combine(c, p, salt, key);
    mbedtls_platform_zeroize(c, sizeof(c));
    mbedtls_platform_zeroize(p, sizeof(p));
    return ok;
}
static bool gcm_seal(const uint8_t key[32], const uint8_t secret[32], wrapped_root_t *rec) {
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 32, rec->iv, sizeof(rec->iv), NULL, 0,
                                        secret, rec->ciphertext, sizeof(rec->tag), rec->tag) == 0;
    mbedtls_gcm_free(&gcm);
    return ok;
}
static bool gcm_open(const uint8_t key[32], const wrapped_root_t *rec, uint8_t secret[32]) {
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_auth_decrypt(&gcm, 32, rec->iv, sizeof(rec->iv), NULL, 0,
                                       rec->tag, sizeof(rec->tag), rec->ciphertext, secret) == 0;
    mbedtls_gcm_free(&gcm);
    if (!ok) mbedtls_platform_zeroize(secret, 32);
    return ok;
}
static bool wrap_root(uint8_t ver, const uint8_t pin_hash[16], const uint8_t secret[32], wrapped_root_t *rec) {
    uint8_t key[32] = {0};
    rec->version = ver;
    fc_random(rec->salt, sizeof(rec->salt));
    fc_random(rec->iv, sizeof(rec->iv));
    bool ok = derive_key(ver, pin_hash, rec->salt, key) && gcm_seal(key, secret, rec);
    mbedtls_platform_zeroize(key, sizeof(key));
    return ok;
}
static bool unwrap_root(const uint8_t pin_hash[16], const wrapped_root_t *rec, uint8_t secret[32]) {
    uint8_t key[32] = {0};
    bool ok = derive_key(rec->version, pin_hash, rec->salt, key) && gcm_open(key, rec, secret);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (!ok) mbedtls_platform_zeroize(secret, 32);
    return ok;
}
static const char *rec_key(uint8_t ver) { return ver == 2 ? ROOT_KEY_V2 : ROOT_KEY; }
static bool load_record_v(uint8_t ver, wrapped_root_t *rec) {
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READONLY,&h)!=ESP_OK)return false;
    size_t n=sizeof(*rec);
    esp_err_t e=nvs_get_blob(h,rec_key(ver),rec,&n);
    nvs_close(h);
    return e==ESP_OK && n==sizeof(*rec) && rec->version==ver;
}
static bool record_exists(uint8_t ver) {
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READONLY,&h)!=ESP_OK)return false;
    size_t n=0;
    esp_err_t e=nvs_get_blob(h,rec_key(ver),NULL,&n);
    nvs_close(h);
    return e==ESP_OK;
}
/* Active record: v2 when it exists (never falls back to v1), else v1. */
static bool load_record(wrapped_root_t *rec) {
    if(record_exists(2))return load_record_v(2,rec);
    return load_record_v(1,rec);
}
static bool erase_record(uint8_t ver) {
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_erase_key(h,rec_key(ver));
    if(e==ESP_ERR_NVS_NOT_FOUND)e=ESP_OK;
    if(e==ESP_OK)e=nvs_commit(h);
    nvs_close(h);
    return e==ESP_OK;
}
static bool save_record(const wrapped_root_t *rec,bool initialize_counter) {
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_set_blob(h,rec_key(rec->version),rec,sizeof(*rec));
    if(e==ESP_OK && initialize_counter)e=nvs_set_u32(h,"counter",0);
    if(e==ESP_OK && initialize_counter)e=nvs_set_u8(h,"pin_retries",8);
    if(e==ESP_OK)e=nvs_commit(h);
    nvs_close(h);
    return e==ESP_OK;
}
/* New records are v2 once the chip is provisioned. */
static uint8_t new_record_version(void) { return fk_seal_ready() ? 2 : 1; }
bool fc_init(void) {
    unlocked=false; configured=false;
    mbedtls_platform_zeroize(root,sizeof(root));
    if(nvs_flash_init()!=ESP_OK)return false; /* never auto-erase */
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    /* FAIL CLOSED on an old plaintext root. Explicit erase-flash is required. */
    size_t legacy_size=0;
    esp_err_t e=nvs_get_blob(h,"root_v1",NULL,&legacy_size);
    nvs_close(h);
    if(e==ESP_OK || (e!=ESP_ERR_NVS_NOT_FOUND))return false;
    wrapped_root_t rec;
    configured=load_record(&rec);
    if(!configured){
        /* Fresh flash is legitimate, but never overwrite malformed encrypted data. */
        nvs_handle_t chk;
        if(nvs_open(ROOT_NS,NVS_READONLY,&chk)==ESP_OK){
            size_t size=0;
            e=nvs_get_blob(chk,ROOT_KEY,NULL,&size);
            esp_err_t e2=nvs_get_blob(chk,ROOT_KEY_V2,NULL,&size);
            nvs_close(chk);
            if(e!=ESP_ERR_NVS_NOT_FOUND || e2!=ESP_ERR_NVS_NOT_FOUND)return false;
        }
    }
    if(configured && rec.version==2 && !fk_seal_ready())
        ESP_LOGE(TAG_FC,"root record v2 present but the chip is not usable: FIDO stays locked");
    mbedtls_platform_zeroize(&rec,sizeof(rec));
    return true;
}
bool fc_is_configured(void){return configured;}
bool fc_is_unlocked(void){return unlocked;}
void fc_lock(void){mbedtls_platform_zeroize(root,sizeof(root));unlocked=false;}
bool fc_set_passphrase_hash(const uint8_t pin_hash[16]) {
    if(configured)return false;
    uint8_t fresh[32]={0},verified[32]={0};wrapped_root_t rec={0};
    fk_random_mix(fresh,sizeof(fresh));
    bool ok=wrap_root(new_record_version(),pin_hash,fresh,&rec) && unwrap_root(pin_hash,&rec,verified);
    uint8_t diff=0;
    for(size_t i=0;i<sizeof(fresh);i++)diff|=fresh[i]^verified[i];
    if(diff)ok=false;
    if(ok)ok=save_record(&rec,true);
    mbedtls_platform_zeroize(verified,sizeof(verified));
    mbedtls_platform_zeroize(fresh,sizeof(fresh));
    mbedtls_platform_zeroize(&rec,sizeof(rec));
    if(ok)configured=true;
    return ok;
}
/* v1 -> v2 with the same salt, so the PBKDF2 part p of the v1 unlock is reused and the
 * migration costs one chip MAC instead of another ~5 s PBKDF2. */
static void migrate_root_v2(const uint8_t pin_hash[16], const wrapped_root_t *v1, const uint8_t p[32],
                            const uint8_t secret[32]) {
    wrapped_root_t rec={0}; uint8_t c[32]={0}, key[32]={0}, chk[32]={0};
    rec.version=2;
    memcpy(rec.salt,v1->salt,sizeof(rec.salt));
    fc_random(rec.iv,sizeof(rec.iv));
    bool ok=fk_root_chip_part(rec.salt,pin_hash,c) && v2_combine(c,p,rec.salt,key) &&
            gcm_seal(key,secret,&rec) && gcm_open(key,&rec,chk);
    uint8_t diff=0;
    for(size_t i=0;i<32;i++)diff|=chk[i]^secret[i];
    if(diff)ok=false;
    if(ok)ok=save_record(&rec,false);
    if(ok){
        s_v2_created_this_boot=true;
        ESP_LOGW(TAG_FC,"root migrated to v2 (chip-bound); v1 kept until v2 opens on a later boot");
    } else {
        ESP_LOGE(TAG_FC,"root v2 migration failed; v1 stays active");
    }
    mbedtls_platform_zeroize(&rec,sizeof(rec));
    mbedtls_platform_zeroize(c,sizeof(c));
    mbedtls_platform_zeroize(key,sizeof(key));
    mbedtls_platform_zeroize(chk,sizeof(chk));
}
bool fc_unlock_hash(const uint8_t pin_hash[16]) {
    fc_lock();
    if(!configured)return false;
    wrapped_root_t rec={0};uint8_t recovered[32]={0};
    bool ok=false;
    if(record_exists(2)){
        ok=load_record_v(2,&rec) && unwrap_root(pin_hash,&rec,recovered);
        if(ok && !s_v2_created_this_boot && record_exists(1)){
            if(erase_record(1))ESP_LOGW(TAG_FC,"root v2 confirmed on a later boot: v1 record erased");
        }
    } else if(load_record_v(1,&rec)){
        uint8_t p[32]={0};
        ok=make_aes_key(pin_hash,rec.salt,p) && gcm_open(p,&rec,recovered);
        if(ok && fk_seal_ready())migrate_root_v2(pin_hash,&rec,p,recovered);
        mbedtls_platform_zeroize(p,sizeof(p));
    }
    if(ok){memcpy(root,recovered,sizeof(root));unlocked=true;}
    mbedtls_platform_zeroize(&rec,sizeof(rec));
    mbedtls_platform_zeroize(recovered,sizeof(recovered));
    return ok;
}
bool fc_check_hash(const uint8_t pin_hash[16]) {
    if(!configured)return false;
    wrapped_root_t rec={0};uint8_t tmp[32]={0};
    bool ok=load_record(&rec) && unwrap_root(pin_hash,&rec,tmp);
    mbedtls_platform_zeroize(&rec,sizeof(rec));
    mbedtls_platform_zeroize(tmp,sizeof(tmp));
    return ok;
}
bool fc_change_passphrase_hash(const uint8_t old_hash[16],const uint8_t new_hash[16]) {
    wrapped_root_t oldrec={0},newrec={0};uint8_t tmp[32]={0},verified[32]={0};
    bool ok=configured && load_record(&oldrec) && unwrap_root(old_hash,&oldrec,tmp);
    uint8_t nv=(oldrec.version==2)?2:new_record_version();
    if(nv==2 && !fk_seal_ready())ok=false;   /* never downgrade a v2 record */
    if(ok)ok=wrap_root(nv,new_hash,tmp,&newrec) && unwrap_root(new_hash,&newrec,verified);
    uint8_t diff=0;
    for(size_t i=0;i<sizeof(tmp);i++)diff|=tmp[i]^verified[i];
    if(diff)ok=false;
    if(ok)ok=save_record(&newrec,false);
    /* A v1 record under the old PIN must not survive next to v2. */
    if(ok && nv==2 && record_exists(1))(void)erase_record(1);
    mbedtls_platform_zeroize(verified,sizeof(verified));
    /* Any previously-unlocked secret survives in RAM, but an old PIN token
       must be revoked by the caller after a successful PIN change. */
    if(ok){memcpy(root,tmp,sizeof(root));unlocked=true;}
    mbedtls_platform_zeroize(&oldrec,sizeof(oldrec));
    mbedtls_platform_zeroize(&newrec,sizeof(newrec));
    mbedtls_platform_zeroize(tmp,sizeof(tmp));
    return ok;
}
uint8_t fc_pin_retries(void){
    nvs_handle_t h;uint8_t retries=0;
    if(nvs_open(ROOT_NS,NVS_READONLY,&h)!=ESP_OK)return 0;
    if(nvs_get_u8(h,"pin_retries",&retries)!=ESP_OK)retries=0;
    nvs_close(h);return retries;
}
bool fc_pin_set_retries(uint8_t n){
    nvs_handle_t h;if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_set_u8(h,"pin_retries",n);if(e==ESP_OK)e=nvs_commit(h);
    nvs_close(h);return e==ESP_OK;
}
/* Signature counter. With the chip provisioned it is base + chip counter 1 (monotonic,
 * cannot be rolled back by rewriting flash); base is fixed once so the value continues
 * above the last NVS value. A chip error fails the operation (no silent NVS fallback). */
static bool chip_counter_base(uint32_t *base){
    nvs_handle_t h;
    if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_get_u32(h,"ctr_base",base);
    if(e==ESP_ERR_NVS_NOT_FOUND){
        uint32_t n=0,c=0;
        (void)nvs_get_u32(h,"counter",&n);
        if(!fk_counter_read(&c)){nvs_close(h);return false;}
        int64_t b=(int64_t)n+1-(int64_t)c;
        *base=b<0?0:(uint32_t)b;
        e=nvs_set_u32(h,"ctr_base",*base);
        if(e==ESP_OK)e=nvs_commit(h);
    }
    nvs_close(h);
    return e==ESP_OK;
}
bool fc_counter_read(uint32_t *c){
    if(!unlocked)return false;
    if(fk_chip_provisioned()){
        uint32_t base=0,v=0;
        if(!chip_counter_base(&base)||!fk_counter_read(&v))return false;
        *c=base+v;return true;
    }
    nvs_handle_t h;if(nvs_open(ROOT_NS,NVS_READONLY,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_get_u32(h,"counter",c);nvs_close(h);return e==ESP_OK;
}
bool fc_counter_increment(uint32_t *c){
    if(fk_chip_provisioned()){
        if(!unlocked)return false;
        uint32_t base=0,v=0;
        if(!chip_counter_base(&base)||!fk_counter_increment(&v))return false;
        *c=base+v;return true;
    }
    uint32_t n;if(!fc_counter_read(&n)||n==UINT32_MAX)return false;
    nvs_handle_t h;if(nvs_open(ROOT_NS,NVS_READWRITE,&h)!=ESP_OK)return false;
    esp_err_t e=nvs_set_u32(h,"counter",n+1);if(e==ESP_OK)e=nvs_commit(h);nvs_close(h);
    if(e!=ESP_OK)return false;
    *c=n+1;return true;
}
/* v1 IDs had an implicit credProtect policy 1. v2 IDs authenticate the
 * policy together with RP ID and nonce; no separate, mutable NVS policy.
 * Both have an unchanged 33-byte length for existing WebAuthn clients. */
static bool id_tag(uint8_t version,const uint8_t rp[32],
                   const uint8_t nonce[16],uint8_t out[32]){
    uint8_t msg[16+32+16]={0};
    memcpy(msg,version==2 ? "FIDO-ID-V2" : "FIDO-ID-V1",10);
    memcpy(msg+16,rp,32);memcpy(msg+48,nonce,16);
    bool ok=hmac(msg,sizeof(msg),out);
    mbedtls_platform_zeroize(msg,sizeof(msg));
    return ok;
}
bool fc_credential_valid(const uint8_t rp[32],const uint8_t *id,size_t n){
    if(!unlocked || !id || n!=FIDO_ID_LEN ||
       (id[0]!=1 && id[0]!=2) ||
       (id[0]==2 && (id[1]<1 || id[1]>3)))return false;
    uint8_t mac[32]={0};
    if(!id_tag(id[0],rp,id+1,mac))return false;
    uint8_t diff=0;for(int i=0;i<16;i++)diff|=mac[i]^id[17+i];
    mbedtls_platform_zeroize(mac,sizeof(mac));return diff==0;
}
bool fc_credential_policy(const uint8_t rp[32],const uint8_t *id,
                          size_t n,uint8_t *policy){
    if(!policy || !fc_credential_valid(rp,id,n))return false;
    *policy=(id[0]==1) ? 1 : id[1];
    return true;
}
bool fc_credential_new_protected(const uint8_t rp[32],uint8_t policy,
                                 uint8_t id[FIDO_ID_LEN]){
    if(!unlocked || !id || policy<1 || policy>3)return false;
    id[0]=2;
    id[1]=policy;
    fc_random(id+2,15);
    uint8_t mac[32]={0};bool ok=id_tag(2,rp,id+1,mac);
    if(ok)memcpy(id+17,mac,16);
    mbedtls_platform_zeroize(mac,sizeof(mac));return ok;
}
bool fc_credential_new(const uint8_t rp[32],uint8_t id[FIDO_ID_LEN]){
    return fc_credential_new_protected(rp,1,id);
}
static int rng_cb(void *ctx,unsigned char *dst,size_t len){(void)ctx;fc_random(dst,len);return 0;}
static bool derive(const uint8_t rp[32],const uint8_t id[FIDO_ID_LEN],mbedtls_ecp_keypair *key){
    if(!fc_credential_valid(rp,id,FIDO_ID_LEN))return false;
    uint8_t msg[16+32+16+1]={0};
    memcpy(msg,"FIDO-KEY-V1",11);memcpy(msg+16,rp,32);memcpy(msg+48,id+1,16);
    if(mbedtls_ecp_group_load(&key->grp,MBEDTLS_ECP_DP_SECP256R1)!=0)return false;
    uint8_t scalar[32];bool ok=false;
    for(unsigned i=0;i<32;i++){
        msg[64]=(uint8_t)i;
        if(!hmac(msg,sizeof(msg),scalar))break;
        if(mbedtls_mpi_read_binary(&key->d,scalar,32)!=0)break;
        if(mbedtls_mpi_cmp_int(&key->d,0)<=0 || mbedtls_mpi_cmp_mpi(&key->d,&key->grp.N)>=0)continue;
        if(mbedtls_ecp_mul(&key->grp,&key->Q,&key->d,&key->grp.G,rng_cb,NULL)==0)ok=true;
        break;
    }
    mbedtls_platform_zeroize(scalar,sizeof(scalar));
    mbedtls_platform_zeroize(msg,sizeof(msg));
    return ok;
}
bool fc_public_key(const uint8_t rp[32],const uint8_t id[FIDO_ID_LEN],uint8_t x[32],uint8_t y[32]){
    mbedtls_ecp_keypair key;mbedtls_ecp_keypair_init(&key);
    bool ok=derive(rp,id,&key);
    if(ok)ok=mbedtls_mpi_write_binary(&key.Q.X,x,32)==0 && mbedtls_mpi_write_binary(&key.Q.Y,y,32)==0;
    mbedtls_ecp_keypair_free(&key);return ok;
}
bool fc_sign(const uint8_t rp[32],const uint8_t id[FIDO_ID_LEN],const uint8_t hash[32],uint8_t sig[80],size_t *sig_len){
    mbedtls_ecp_keypair key;mbedtls_ecp_keypair_init(&key);
    bool ok=derive(rp,id,&key);
    mbedtls_ecdsa_context ecdsa;mbedtls_ecdsa_init(&ecdsa);
    if(ok)ok=mbedtls_ecdsa_from_keypair(&ecdsa,&key)==0;
    if(ok)ok=mbedtls_ecdsa_write_signature(&ecdsa,MBEDTLS_MD_SHA256,hash,32,sig,80,sig_len,rng_cb,NULL)==0;
    mbedtls_ecdsa_free(&ecdsa);mbedtls_ecp_keypair_free(&key);return ok;
}
