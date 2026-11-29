#include "admin_store.h"

#include <string.h>
#include <stdio.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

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

static esp_err_t save_hash(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, NVS_HASH, s_hash, HASH_LEN);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

esp_err_t admin_store_init(void) {
    uint8_t def[HASH_LEN];
    if (!sha256_str(ADMIN_PASS_DEFAULT, def)) return ESP_FAIL;

    nvs_handle_t h;
    size_t n = HASH_LEN;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_blob(h, NVS_HASH, s_hash, &n) == ESP_OK && n == HASH_LEN) {
            nvs_close(h);
            s_is_default = const_eq(s_hash, def, HASH_LEN);
            s_ready = true;
            ESP_LOGI(TAG, "admin store loaded (default_pass=%d)", (int)s_is_default);
            return ESP_OK;
        }
        nvs_close(h);
    }

    memcpy(s_hash, def, HASH_LEN);
    s_is_default = true;
    esp_err_t e = save_hash();
    s_ready = (e == ESP_OK);
    ESP_LOGW(TAG, "admin password reset to default 'admin'");
    return e;
}

bool admin_is_default_password(void) { return s_is_default; }

bool admin_check_login(const char *user, const char *pass) {
    if (!s_ready || !user || !pass) return false;
    if (strcmp(user, ADMIN_USER_DEFAULT) != 0) return false;
    uint8_t h[HASH_LEN];
    if (!sha256_str(pass, h)) return false;
    bool ok = const_eq(h, s_hash, HASH_LEN);
    mbedtls_platform_zeroize(h, sizeof(h));
    return ok;
}

esp_err_t admin_change_password(const char *old_pass, const char *new_pass) {
    if (!s_ready || !old_pass || !new_pass) return ESP_ERR_INVALID_ARG;
    size_t nlen = strlen(new_pass);
    if (nlen < 4 || nlen > 64) return ESP_ERR_INVALID_ARG;
    if (!admin_check_login(ADMIN_USER_DEFAULT, old_pass)) return ESP_ERR_INVALID_STATE;

    uint8_t h[HASH_LEN];
    if (!sha256_str(new_pass, h)) return ESP_FAIL;
    memcpy(s_hash, h, HASH_LEN);
    mbedtls_platform_zeroize(h, sizeof(h));
    esp_err_t e = save_hash();
    if (e == ESP_OK) {
        uint8_t def[HASH_LEN];
        sha256_str(ADMIN_PASS_DEFAULT, def);
        s_is_default = const_eq(s_hash, def, HASH_LEN);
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
        if (strcmp(s_sessions[i].token, token) == 0) return &s_sessions[i];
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
