#include "fk_secure.h"

#include <stdio.h>
#include <string.h>

#include "atecc.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/x509_crt.h"
#include "nvs.h"

static const char *TAG = "fk_secure";

#define CHIP_NS "fk_chip"
#define TLS_NS "fk_tls"
#define SEAL_MAGIC "FKS2"
#define DEF_MAGIC "FKD1"
#define MAC_RETRIES 3

extern const uint8_t fk_defaults_bin_start[] asm("_binary_fk_defaults_bin_start");
extern const uint8_t fk_defaults_bin_end[] asm("_binary_fk_defaults_bin_end");
extern const unsigned char servercert_pem_start[] asm("_binary_servercert_pem_start");
extern const unsigned char servercert_pem_end[] asm("_binary_servercert_pem_end");

static bool s_prov;            /* chip provisioned and usable */
static bool s_failed;          /* provisioned earlier, chip now missing / failing */
static bool s_seal;            /* s_kdata valid */
static uint8_t s_kdata[32];    /* TOTP / Wi-Fi data key, internal RAM */
static uint8_t s_sn[9];
static uint8_t *s_def_plain;   /* decrypted defaults TLV, internal heap */
static size_t s_def_len;
static const char *s_def[FK_DEF_MAX];
static size_t s_def_n[FK_DEF_MAX];
static unsigned char *s_tls_key; /* generated fallback (PEM, NUL terminated) */
static size_t s_tls_key_len;
static unsigned char *s_tls_crt;
static size_t s_tls_crt_len;
static const char *s_tls_src = "none";
static uint8_t s_id_fpr[8];
static bool s_id_fpr_ok;
static bool s_counter_ok;

/* ---------------------------------------------------------------- small crypto helpers */

static void zero(void *p, size_t n) { mbedtls_platform_zeroize(p, n); }

static bool sha256(const uint8_t *d, size_t n, uint8_t out[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md && mbedtls_md(md, d, n, out) == 0;
}

static bool hmac256(const uint8_t *k, size_t kl, const uint8_t *d, size_t dl, uint8_t out[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md && mbedtls_md_hmac(md, k, kl, d, dl, out) == 0;
}

bool fk_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *info, size_t info_len, uint8_t out[32]) {
    /* RFC 5869 with L = 32 (one block). */
    uint8_t prk[32];
    uint8_t t[64 + 1];
    if (info_len > 64) return false;
    bool ok = hmac256(salt, salt_len, ikm, ikm_len, prk);
    if (ok) {
        memcpy(t, info, info_len);
        t[info_len] = 0x01;
        ok = hmac256(prk, sizeof(prk), t, info_len + 1, out);
    }
    zero(prk, sizeof(prk));
    zero(t, sizeof(t));
    return ok;
}

void fk_challenge(const char *label, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                  uint8_t out[32]) {
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md && mbedtls_md_setup(&c, md, 0) == 0 && mbedtls_md_starts(&c) == 0) {
        mbedtls_md_update(&c, (const uint8_t *)label, strlen(label));
        if (a && alen) mbedtls_md_update(&c, a, alen);
        if (b && blen) mbedtls_md_update(&c, b, blen);
        mbedtls_md_finish(&c, out);
    } else {
        memset(out, 0, 32);
    }
    mbedtls_md_free(&c);
}

/* Software model of the ATECC608 MAC command, mode 0x00 (key from slot, challenge from
 * input, no OTP, no full serial): SHA-256 over 88 bytes, same as cryptoauthlib atcah_mac. */
void fk_sw_mac(const uint8_t key[32], uint16_t slot, const uint8_t challenge[32],
               const uint8_t sn[9], uint8_t out[32]) {
    uint8_t m[88] = {0};
    memcpy(m, key, 32);
    memcpy(m + 32, challenge, 32);
    m[64] = 0x08;               /* MAC opcode */
    m[65] = 0x00;               /* mode */
    m[66] = (uint8_t)(slot & 0xFF);
    m[67] = (uint8_t)(slot >> 8);
    /* 68..75 OTP[0:7] = 0, 76..78 OTP[8:10] = 0 */
    m[79] = sn[8];
    /* 80..83 SN[4:7] = 0 */
    m[84] = sn[0];
    m[85] = sn[1];
    /* 86..87 SN[2:3] = 0 */
    sha256(m, sizeof(m), out);
    zero(m, sizeof(m));
}

static bool chip_mac(uint16_t slot, const uint8_t chal[32], uint8_t out[32]) {
    for (int i = 0; i < MAC_RETRIES; i++) {
        if (atecc_mac(slot, chal, out) == ESP_OK) return true;
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    memset(out, 0, 32);
    return false;
}

static bool chip_derive(uint16_t slot, const char *label, const uint8_t *a, size_t alen,
                        const uint8_t *b, size_t blen, uint8_t out[32]) {
    uint8_t chal[32];
    fk_challenge(label, a, alen, b, blen, chal);
    bool ok = chip_mac(slot, chal, out);
    zero(chal, sizeof(chal));
    return ok;
}

static int rng_cb(void *ctx, unsigned char *buf, size_t n) {
    (void)ctx;
    esp_fill_random(buf, n);
    return 0;
}

void fk_random_mix(uint8_t *buf, size_t n) {
    esp_fill_random(buf, n);
    if (!s_prov) return;
    uint8_t r[32], blk[32];
    if (atecc_random(r) != ESP_OK) return;
    for (size_t off = 0, ctr = 0; off < n; off += 32, ctr++) {
        uint8_t c = (uint8_t)ctr;
        uint8_t in[33];
        memcpy(in, r, 32);
        in[32] = c;
        sha256(in, sizeof(in), blk);
        for (size_t i = 0; i < 32 && off + i < n; i++) buf[off + i] ^= blk[i];
        zero(in, sizeof(in));
    }
    zero(r, sizeof(r));
    zero(blk, sizeof(blk));
}

/* ---------------------------------------------------------------- defaults blob */

static void defaults_key_from_mac(const uint8_t mac[32], uint8_t key[32]) {
    static const char salt[] = "FK-DEFAULTS";
    static const char info[] = "defaults aes-256-gcm v1";
    fk_hkdf_sha256((const uint8_t *)salt, sizeof(salt) - 1, mac, 32,
                   (const uint8_t *)info, sizeof(info) - 1, key);
}

/* Decrypts the embedded blob into a fresh internal-RAM buffer. */
static bool defaults_open(const uint8_t key[32], uint8_t **out, size_t *out_len) {
    const uint8_t *b = fk_defaults_bin_start;
    size_t n = (size_t)(fk_defaults_bin_end - fk_defaults_bin_start);
    if (n < 4 + 12 + 16 + 4 || memcmp(b, DEF_MAGIC, 4) != 0) return false;
    size_t ct_len = n - 4 - 12 - 16;
    uint8_t *pt = heap_caps_malloc(ct_len, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!pt) return false;
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_auth_decrypt(&g, ct_len, b + 4, 12, b, 4, b + n - 16, 16, b + 16, pt) == 0;
    mbedtls_gcm_free(&g);
    if (!ok) {
        zero(pt, ct_len);
        heap_caps_free(pt);
        return false;
    }
    *out = pt;
    *out_len = ct_len;
    return true;
}

static bool defaults_parse(uint8_t *pt, size_t len) {
    const char *d[FK_DEF_MAX] = {0};
    size_t dn[FK_DEF_MAX] = {0};
    size_t i = 0;
    while (i + 3 <= len) {
        uint8_t id = pt[i];
        size_t l = (size_t)pt[i + 1] | ((size_t)pt[i + 2] << 8);
        i += 3;
        if (id == 0) break;
        if (i + l > len || l == 0 || pt[i + l - 1] != 0) return false;
        if (id < FK_DEF_MAX) {
            d[id] = (const char *)&pt[i];
            dn[id] = l;
        }
        i += l;
    }
    memcpy(s_def, d, sizeof(s_def));
    memcpy(s_def_n, dn, sizeof(s_def_n));
    return true;
}

bool fk_defaults_check_key_mac(const uint8_t mac[32]) {
    uint8_t key[32];
    defaults_key_from_mac(mac, key);
    uint8_t *pt = NULL;
    size_t len = 0;
    bool ok = defaults_open(key, &pt, &len);
    zero(key, sizeof(key));
    if (pt) {
        zero(pt, len);
        heap_caps_free(pt);
    }
    return ok;
}

const char *fk_default(fk_default_id_t id) {
    if (id <= 0 || id >= FK_DEF_MAX) return NULL;
    return s_def[id];
}
size_t fk_default_len(fk_default_id_t id) {
    if (id <= 0 || id >= FK_DEF_MAX) return 0;
    return s_def_n[id];
}
bool fk_defaults_available(void) { return s_def_plain != NULL; }

/* ---------------------------------------------------------------- state */

bool fk_chip_provisioned(void) { return s_prov; }
bool fk_chip_failed(void) { return s_failed; }
bool fk_seal_ready(void) { return s_seal; }

static uint8_t nvs_prov_flag(void) {
    nvs_handle_t h;
    uint8_t v = 0;
    if (nvs_open(CHIP_NS, NVS_READONLY, &h) == ESP_OK) {
        (void)nvs_get_u8(h, "prov", &v);
        uint8_t pub[64];
        size_t n = sizeof(pub);
        if (nvs_get_blob(h, "id_pub", pub, &n) == ESP_OK && n == sizeof(pub)) {
            uint8_t f[32];
            sha256(pub, sizeof(pub), f);
            memcpy(s_id_fpr, f, sizeof(s_id_fpr));
            s_id_fpr_ok = true;
        }
        nvs_close(h);
    }
    return v;
}

void fk_secure_init(void) {
    s_prov = s_failed = s_seal = false;
    const uint8_t flag = nvs_prov_flag();
    const bool chip = atecc_ready();
    if (chip) (void)atecc_serial(s_sn);
    const bool locked = chip && atecc_config_locked() && atecc_data_locked();

    if (locked) {
        /* The chip counts as ours when the slot-3 MAC opens this firmware's defaults blob.
         * This also covers a factory reset (NVS wiped, chip unchanged). */
        uint8_t mac[32], key[32];
        bool dok = false;
        if (chip_derive(FK_SLOT_WEB, "FK-DEFAULTS-V1", NULL, 0, NULL, 0, mac)) {
            defaults_key_from_mac(mac, key);
            dok = defaults_open(key, &s_def_plain, &s_def_len) && defaults_parse(s_def_plain, s_def_len);
            if (!dok && s_def_plain) {
                zero(s_def_plain, s_def_len);
                heap_caps_free(s_def_plain);
                s_def_plain = NULL;
            }
        }
        /* Ours = provisioning record in NVS, or (after a factory reset wiped NVS) the slot-3
         * MAC opens the defaults blob. The data key does NOT depend on the defaults blob, so a
         * firmware built with a wrong web secret only loses the defaults, never sealed data. */
        const bool ours = dok || flag == 1;
        if (ours) {
            static const char ds[] = "FK-DATA";
            static const char di[] = "data aes-256-gcm v1";
            s_seal = chip_derive(FK_SLOT_DEVICE, "FK-DATA-V1", NULL, 0, NULL, 0, mac) &&
                     fk_hkdf_sha256((const uint8_t *)ds, sizeof(ds) - 1, mac, 32,
                                    (const uint8_t *)di, sizeof(di) - 1, s_kdata);
            if (!s_seal) zero(s_kdata, sizeof(s_kdata));
        }
        zero(mac, sizeof(mac));
        zero(key, sizeof(key));
        s_prov = ours && s_seal;
        s_failed = ours && !s_seal;
        uint32_t c = 0;
        s_counter_ok = s_prov && atecc_counter_read(FK_COUNTER_FIDO, &c) == ESP_OK;
        if (s_prov)
            ESP_LOGI(TAG, "chip provisioned: data key ready, defaults %s, counter %s, identity record %s",
                     dok ? "unlocked" : "UNAVAILABLE (web secret of this build does not match)",
                     s_counter_ok ? "ok" : "FAILED", s_id_fpr_ok ? "present" : "missing");
        else if (s_failed)
            ESP_LOGE(TAG, "chip provisioned earlier but the data key failed: fallback mode, sealed data untouched");
        else
            ESP_LOGW(TAG, "chip zones are locked but provisioning did not finish (or keys do not match)");
    } else if (flag == 1) {
        s_failed = true;
        ESP_LOGE(TAG, "chip was provisioned but is %s: sealed data and defaults unavailable (fallback mode)",
                 chip ? "not locked as expected" : "missing");
    } else {
        ESP_LOGI(TAG, "chip not provisioned (%s): v1 storage, defaults blob locked, generated TLS key",
                 chip ? "config/data unlocked" : "no chip");
    }
}

bool fk_identity_recorded(void) { return s_id_fpr_ok; }

/* ---------------------------------------------------------------- sealed NVS blobs */

esp_err_t fk_seal_write(nvs_handle_t h, const char *key, const void *plain, size_t len) {
    if (!s_seal) return ESP_ERR_INVALID_STATE;
    if (!key || (!plain && len)) return ESP_ERR_INVALID_ARG;
    size_t total = 4 + 12 + 16 + len;
    uint8_t *buf = heap_caps_malloc(total, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!buf) return ESP_ERR_NO_MEM;
    memcpy(buf, SEAL_MAGIC, 4);
    esp_fill_random(buf + 4, 12);
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, s_kdata, 256) == 0 &&
              mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, len, buf + 4, 12,
                                        (const uint8_t *)key, strlen(key), plain, buf + 32, 16, buf + 16) == 0;
    mbedtls_gcm_free(&g);
    esp_err_t e = ok ? nvs_set_blob(h, key, buf, total) : ESP_FAIL;
    zero(buf, total);
    heap_caps_free(buf);
    return e;
}

esp_err_t fk_seal_read(nvs_handle_t h, const char *key, void *plain, size_t cap, size_t *out_len) {
    if (!key || !plain) return ESP_ERR_INVALID_ARG;
    size_t total = 0;
    esp_err_t e = nvs_get_blob(h, key, NULL, &total);
    if (e != ESP_OK) return e;
    if (!s_seal) return ESP_ERR_INVALID_STATE;
    if (total < 32 || total - 32 > cap) return ESP_ERR_INVALID_SIZE;
    uint8_t *buf = heap_caps_malloc(total, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!buf) return ESP_ERR_NO_MEM;
    e = nvs_get_blob(h, key, buf, &total);
    if (e == ESP_OK && memcmp(buf, SEAL_MAGIC, 4) != 0) e = ESP_ERR_INVALID_VERSION;
    if (e == ESP_OK) {
        size_t len = total - 32;
        mbedtls_gcm_context g;
        mbedtls_gcm_init(&g);
        bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, s_kdata, 256) == 0 &&
                  mbedtls_gcm_auth_decrypt(&g, len, buf + 4, 12, (const uint8_t *)key, strlen(key),
                                           buf + 16, 16, buf + 32, plain) == 0;
        mbedtls_gcm_free(&g);
        if (!ok) {
            zero(plain, len);
            e = ESP_ERR_INVALID_CRC;
        } else if (out_len) {
            *out_len = len;
        }
    }
    zero(buf, total);
    heap_caps_free(buf);
    return e;
}

/* ---------------------------------------------------------------- FIDO / admin / counter */

bool fk_root_chip_part(const uint8_t salt[16], const uint8_t pin_hash[16], uint8_t out[32]) {
    if (!s_prov) return false;
    return chip_derive(FK_SLOT_DEVICE, "FK-ROOT-V2", salt, 16, pin_hash, 16, out);
}

bool fk_admin_chip_hash(const uint8_t salt[16], const char *pass, uint8_t out[32]) {
    if (!s_prov || !pass) return false;
    return chip_derive(FK_SLOT_WEB, "FK-ADMIN-V1", salt, 16, (const uint8_t *)pass, strlen(pass), out);
}

bool fk_counter_read(uint32_t *v) {
    if (!s_prov || !v) return false;
    for (int i = 0; i < 2; i++)
        if (atecc_counter_read(FK_COUNTER_FIDO, v) == ESP_OK) return true;
    return false;
}

bool fk_counter_increment(uint32_t *v) {
    if (!s_prov || !v) return false;
    uint32_t before = 0;
    if (!fk_counter_read(&before)) return false;
    if (atecc_counter_increment(FK_COUNTER_FIDO, v) == ESP_OK && *v > before) return true;
    /* The increment may have happened even if the response was lost: re-read. */
    uint32_t after = 0;
    if (fk_counter_read(&after) && after > before) {
        *v = after;
        return true;
    }
    return false;
}

/* ---------------------------------------------------------------- TLS identity */

static bool tls_load_nvs(void) {
    nvs_handle_t h;
    if (nvs_open(TLS_NS, NVS_READONLY, &h) != ESP_OK) return false;
    size_t kl = 0, cl = 0;
    bool ok = nvs_get_blob(h, "key", NULL, &kl) == ESP_OK && nvs_get_blob(h, "crt", NULL, &cl) == ESP_OK &&
              kl > 1 && kl < 1024 && cl > 1 && cl < 2048;
    if (ok) {
        s_tls_key = heap_caps_malloc(kl, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        s_tls_crt = heap_caps_malloc(cl, MALLOC_CAP_8BIT);
        ok = s_tls_key && s_tls_crt && nvs_get_blob(h, "key", s_tls_key, &kl) == ESP_OK &&
             nvs_get_blob(h, "crt", s_tls_crt, &cl) == ESP_OK && s_tls_key[kl - 1] == 0 && s_tls_crt[cl - 1] == 0;
    }
    nvs_close(h);
    if (!ok) {
        if (s_tls_key) { zero(s_tls_key, kl); heap_caps_free(s_tls_key); }
        if (s_tls_crt) heap_caps_free(s_tls_crt);
        s_tls_key = s_tls_crt = NULL;
        return false;
    }
    s_tls_key_len = kl;
    s_tls_crt_len = cl;
    return true;
}

/* Self-signed P-256 certificate for the panel when the defaults blob is locked. */
static bool tls_generate(void) {
    mbedtls_pk_context pk;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&pk);
    mbedtls_x509write_crt_init(&crt);
    unsigned char *kbuf = heap_caps_calloc(1, 512, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    unsigned char *cbuf = heap_caps_calloc(1, 1536, MALLOC_CAP_8BIT);
    uint8_t serial[16];
    esp_fill_random(serial, sizeof(serial));
    serial[0] &= 0x7F;
    bool ok = kbuf && cbuf &&
              mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
              mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), rng_cb, NULL) == 0;
    if (ok) {
        mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&crt, &pk);
        mbedtls_x509write_crt_set_issuer_key(&crt, &pk);
        ok = mbedtls_x509write_crt_set_subject_name(&crt, "CN=fidokey.local,O=Fidokey") == 0 &&
             mbedtls_x509write_crt_set_issuer_name(&crt, "CN=fidokey.local,O=Fidokey") == 0 &&
             mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) == 0 &&
             mbedtls_x509write_crt_set_validity(&crt, "20260101000000", "20451231235959") == 0 &&
             mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1) == 0 &&
             mbedtls_x509write_crt_pem(&crt, cbuf, 1536, rng_cb, NULL) == 0 &&
             mbedtls_pk_write_key_pem(&pk, kbuf, 512) == 0;
    }
    if (ok) {
        size_t kl = strlen((char *)kbuf) + 1, cl = strlen((char *)cbuf) + 1;
        nvs_handle_t h;
        if (nvs_open(TLS_NS, NVS_READWRITE, &h) == ESP_OK) {
            esp_err_t e = nvs_set_blob(h, "key", kbuf, kl);
            if (e == ESP_OK) e = nvs_set_blob(h, "crt", cbuf, cl);
            if (e == ESP_OK) e = nvs_commit(h);
            nvs_close(h);
            ok = e == ESP_OK;
        } else {
            ok = false;
        }
    }
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&pk);
    if (kbuf) { zero(kbuf, 512); heap_caps_free(kbuf); }
    if (cbuf) heap_caps_free(cbuf);
    return ok && tls_load_nvs();
}

bool fk_tls_get(const unsigned char **cert, size_t *cert_len,
                const unsigned char **key, size_t *key_len, const char **source) {
    const char *k = fk_default(FK_DEF_TLS_KEY);
    if (k) {
        *cert = servercert_pem_start;
        *cert_len = (size_t)(servercert_pem_end - servercert_pem_start);
        *key = (const unsigned char *)k;
        *key_len = fk_default_len(FK_DEF_TLS_KEY);
        s_tls_src = "defaults";
    } else {
        if (!s_tls_key && !tls_load_nvs()) {
            ESP_LOGW(TAG, "defaults locked: generating a device TLS key for the panel");
            if (!tls_generate()) {
                ESP_LOGE(TAG, "TLS key generation failed; HTTPS stays off");
                s_tls_src = "none";
                return false;
            }
        }
        *cert = s_tls_crt;
        *cert_len = s_tls_crt_len;
        *key = s_tls_key;
        *key_len = s_tls_key_len;
        s_tls_src = "generated";
    }
    if (source) *source = s_tls_src;
    return true;
}

/* ---------------------------------------------------------------- status */

static uint8_t seal_marker(const char *part, const char *ns) {
    nvs_handle_t h;
    uint8_t v = 0;
    esp_err_t e = part ? nvs_open_from_partition(part, ns, NVS_READONLY, &h) : nvs_open(ns, NVS_READONLY, &h);
    if (e == ESP_OK) {
        (void)nvs_get_u8(h, "seal", &v);
        nvs_close(h);
    }
    return v;
}

static int root_version(void) {
    nvs_handle_t h;
    size_t n = 0;
    int v = 0;
    if (nvs_open("fido_lab", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_blob(h, "root_enc_v2", NULL, &n) == ESP_OK) v = 2;
        else if (nvs_get_blob(h, "root_enc_v1", NULL, &n) == ESP_OK) v = 1;
        nvs_close(h);
    }
    return v;
}

int fk_status_json(char *buf, size_t n) {
    char fpr[17] = "";
    if (s_id_fpr_ok)
        for (int i = 0; i < 8; i++) snprintf(fpr + i * 2, 3, "%02x", s_id_fpr[i]);
    int r = snprintf(buf, n,
                     "{\"present\":%s,\"bus\":\"%s\",\"config_locked\":%s,\"data_locked\":%s,"
                     "\"provisioned\":%s,\"failed\":%s,\"seal\":%s,\"defaults\":%s,\"tls\":\"%s\","
                     "\"root_version\":%d,\"otp_seal\":%u,\"wifi_seal\":%u,\"counter\":\"%s\","
                     "\"identity_fpr\":\"%s\"}",
                     atecc_ready() ? "true" : "false", atecc_bus_name(),
                     atecc_config_locked() ? "true" : "false", atecc_data_locked() ? "true" : "false",
                     s_prov ? "true" : "false", s_failed ? "true" : "false", s_seal ? "true" : "false",
                     s_def_plain ? "true" : "false", s_tls_src, root_version(),
                     (unsigned)seal_marker("otpstore", "totp"), (unsigned)seal_marker(NULL, "netcfg"),
                     s_prov ? (s_counter_ok ? "chip" : "chip-error") : "nvs", fpr);
    return (r < 0 || (size_t)r >= n) ? -1 : r;
}
