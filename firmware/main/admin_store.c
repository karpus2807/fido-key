#include "admin_store.h"

#include <string.h>
#include <stdio.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"
#include "fk_secure.h"
#include "uart_link.h"

static const char *TAG = "admin";
static const char *NVS_NS = "admin";
static const char *NVS_HASH = "phash";

#define HASH_LEN 32
#define SESSION_TTL_US (30LL * 60 * 1000000) /* 30 min */

static uint8_t s_hash[HASH_LEN];
static bool s_ready;
static bool s_is_default;

typedef struct {
    char token[33];
    int64_t expires_us;
    bool used;
} session_t;

static session_t s_sessions[4];

static bool sha256_str(const char *s, uint8_t out[HASH_LEN]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md || !s) return false;
    return mbedtls_md(md, (const uint8_t *)s, strlen(s), out) == 0;
}

static bool const_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

/* v1: SHA-256(password) in "phash" (pre-chip). v2: salt[16] || chip MAC over
 * SHA-256("FK-ADMIN-V1" || salt || password) in "phash2" (slot 3 of the ATECC608B), so the
 * stored value is useless without the chip. v1 is upgraded to v2 at the next good login. */
static const char *NVS_HASH2 = "phash2";
static uint8_t s_ver;              /* 1 or 2 */
static uint8_t s_salt[16];

static bool compute(uint8_t ver, const uint8_t salt[16], const char *pass, uint8_t out[HASH_LEN]) {
    if (ver == 1) return sha256_str(pass, out);
    if (ver == 2) return fk_admin_chip_hash(salt, pass, out);
    return false;
}

static esp_err_t save_hash(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    if (s_ver == 2) {
        uint8_t rec[16 + HASH_LEN];
        memcpy(rec, s_salt, 16);
        memcpy(rec + 16, s_hash, HASH_LEN);
        e = nvs_set_blob(h, NVS_HASH2, rec, sizeof(rec));
        if (e == ESP_OK) {
            esp_err_t x = nvs_erase_key(h, NVS_HASH);
            if (x != ESP_OK && x != ESP_ERR_NVS_NOT_FOUND) e = x;
        }
        mbedtls_platform_zeroize(rec, sizeof(rec));
    } else {
        e = nvs_set_blob(h, NVS_HASH, s_hash, HASH_LEN);
    }
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static bool verify(const char *pass) {
    uint8_t h[HASH_LEN];
    if (!compute(s_ver, s_salt, pass, h)) return false;
    bool ok = const_eq(h, s_hash, HASH_LEN);
    mbedtls_platform_zeroize(h, sizeof(h));
    return ok;
}

static void refresh_default_flag(void) {
    const char *def = fk_default(FK_DEF_ADMIN_PASS);
    const char *old = fk_default(FK_DEF_ADMIN_LEGACY);
    if (def || old) s_is_default = (def && verify(def)) || (old && verify(old));
}

/* New hash for pass in the strongest available version. */
static bool set_password(const char *pass) {
    uint8_t ver = fk_chip_provisioned() ? 2 : 1;
    if (s_ver == 2 && ver != 2) return false; /* never downgrade */
    uint8_t salt[16], h[HASH_LEN], chk[HASH_LEN];
    fk_random_mix(salt, sizeof(salt));
    bool ok = compute(ver, salt, pass, h) && compute(ver, salt, pass, chk) && const_eq(h, chk, HASH_LEN);
    if (ok) {
        s_ver = ver;
        memcpy(s_salt, salt, 16);
        memcpy(s_hash, h, HASH_LEN);
    }
    mbedtls_platform_zeroize(h, sizeof(h));
    mbedtls_platform_zeroize(chk, sizeof(chk));
    return ok;
}

/* No stored hash and no defaults (chip not provisioned / missing): one-time random
 * password, shown on the display only (never logged). */
static esp_err_t set_one_time_password(void) {
    static const char alphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";
    char pw[11];
    uint8_t r[10];
    esp_fill_random(r, sizeof(r));
    for (int i = 0; i < 10; i++) pw[i] = alphabet[r[i] % (sizeof(alphabet) - 1)];
    pw[10] = 0;
    esp_err_t e = set_password(pw) ? save_hash() : ESP_FAIL;
    if (e == ESP_OK) {
        char m[48];
        snprintf(m, sizeof(m), "Web admin password: %s", pw);
        (void)uart_link_send_msg(m);
        mbedtls_platform_zeroize(m, sizeof(m));
        ESP_LOGW(TAG, "no stored admin password and no defaults: one-time password shown on the display");
    }
    mbedtls_platform_zeroize(pw, sizeof(pw));
    mbedtls_platform_zeroize(r, sizeof(r));
    return e;
}

esp_err_t admin_store_init(void) {
    nvs_handle_t h;
    s_ver = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        uint8_t rec[16 + HASH_LEN];
        size_t n = sizeof(rec);
        if (nvs_get_blob(h, NVS_HASH2, rec, &n) == ESP_OK && n == sizeof(rec)) {
            memcpy(s_salt, rec, 16);
            memcpy(s_hash, rec + 16, HASH_LEN);
            s_ver = 2;
        } else {
            n = HASH_LEN;
            if (nvs_get_blob(h, NVS_HASH, s_hash, &n) == ESP_OK && n == HASH_LEN) s_ver = 1;
        }
        mbedtls_platform_zeroize(rec, sizeof(rec));
        nvs_close(h);
    }
    if (s_ver) {
        s_ready = true;
        s_is_default = false;
        refresh_default_flag();
        if (s_ver == 2 && !fk_chip_provisioned())
            ESP_LOGE(TAG, "admin hash v2 needs the chip, which is not usable: web login refused (factory reset restores access)");
        ESP_LOGI(TAG, "admin store loaded (v%u, default_pass=%d)", (unsigned)s_ver, (int)s_is_default);
        return ESP_OK;
    }
    esp_err_t e;
    const char *def = fk_default(FK_DEF_ADMIN_PASS);
    if (def) {
        e = set_password(def) ? save_hash() : ESP_FAIL;
        s_is_default = true;
        if (e == ESP_OK) ESP_LOGW(TAG, "admin password reset to the default");
    } else {
        e = set_one_time_password();
        s_is_default = true;
    }
    s_ready = (e == ESP_OK);
    return e;
}

bool admin_is_default_password(void) { return s_is_default; }

bool admin_check_login(const char *user, const char *pass) {
    if (!s_ready || !user || !pass) return false;
    const char *du = fk_default(FK_DEF_ADMIN_USER);
    /* Without the defaults blob the user name is unknown: only the password counts. */
    if (du ? strcmp(user, du) != 0 : !user[0]) return false;
    bool ok = verify(pass);
    if (ok && s_ver == 1 && fk_chip_provisioned()) {
        uint8_t ov = s_ver, os[16], oh[HASH_LEN];
        memcpy(os, s_salt, 16);
        memcpy(oh, s_hash, HASH_LEN);
        if (set_password(pass) && save_hash() == ESP_OK) {
            ESP_LOGW(TAG, "admin hash upgraded to v2 (chip-bound)");
        } else {
            s_ver = ov;
            memcpy(s_salt, os, 16);
            memcpy(s_hash, oh, HASH_LEN);
            ESP_LOGE(TAG, "admin hash v2 upgrade failed; v1 kept");
        }
        mbedtls_platform_zeroize(oh, sizeof(oh));
    }
    return ok;
}

esp_err_t admin_change_password(const char *old_pass, const char *new_pass) {
    if (!s_ready || !old_pass || !new_pass) return ESP_ERR_INVALID_ARG;
    size_t nlen = strlen(new_pass);
    if (nlen < 4 || nlen > 64) return ESP_ERR_INVALID_ARG;
    if (!verify(old_pass)) return ESP_ERR_INVALID_STATE;
    if (!set_password(new_pass)) return ESP_FAIL;
    esp_err_t e = save_hash();
    if (e == ESP_OK) {
        s_is_default = false;
        refresh_default_flag();
        /* Kill all sessions after password change */
        memset(s_sessions, 0, sizeof(s_sessions));
        ESP_LOGI(TAG, "admin password changed");
    }
    return e;
}

bool admin_session_create(char *token_out, size_t token_len) {
    if (!token_out || token_len < 33) return false;
    int slot = -1;
    for (int i = 0; i < 4; i++) {
        if (!s_sessions[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        /* Reuse oldest */
        slot = 0;
        int64_t oldest = s_sessions[0].expires_us;
        for (int i = 1; i < 4; i++) {
            if (s_sessions[i].expires_us < oldest) {
                oldest = s_sessions[i].expires_us;
                slot = i;
            }
        }
    }
    uint8_t rnd[16];
    esp_fill_random(rnd, sizeof(rnd));
    for (int i = 0; i < 16; i++)
        sprintf(token_out + i * 2, "%02x", rnd[i]);
    token_out[32] = 0;
    memset(&s_sessions[slot], 0, sizeof(s_sessions[slot]));
    memcpy(s_sessions[slot].token, token_out, 33);
    s_sessions[slot].expires_us = esp_timer_get_time() + SESSION_TTL_US;
    s_sessions[slot].used = true;
    return true;
}

static session_t *find_session(const char *token) {
    if (!token || strlen(token) != 32) return NULL;
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < 4; i++) {
        if (!s_sessions[i].used) continue;
        if (s_sessions[i].expires_us < now) {
            s_sessions[i].used = false;
            continue;
        }
        if (strlen(token) == 32 && const_eq((const uint8_t *)s_sessions[i].token,
                                            (const uint8_t *)token, 32)) return &s_sessions[i];
    }
    return NULL;
}

bool admin_session_valid(const char *token) {
    return find_session(token) != NULL;
}

void admin_session_touch(const char *token) {
    session_t *s = find_session(token);
    if (s) s->expires_us = esp_timer_get_time() + SESSION_TTL_US;
}

void admin_session_destroy(const char *token) {
    session_t *s = find_session(token);
    if (s) memset(s, 0, sizeof(*s));
}
