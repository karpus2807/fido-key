#include "totp.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "ds3231.h"
#include "esp_err.h"
#include "esp_log.h"
#include "mbedtls/md.h"
#include "nvs.h"

static const char *TAG = "totp";
static const char *NVS_NS = "totp";
static const char *NVS_KEY = "acc25"; /* 25 slots; migrates from acc2 (8) */
static const char *NVS_KEY_LEGACY = "acc2";
#define TOTP_LEGACY_MAX 8

static totp_account_t s_acc[TOTP_MAX_ACCOUNTS];
static bool s_ready;
static bool s_time_set;

static int b32_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static int base32_decode(const char *in, uint8_t *out, size_t out_max) {
    uint32_t buf = 0;
    int bits = 0;
    size_t n = 0;
    for (; *in; in++) {
        if (*in == '=' || isspace((unsigned char)*in)) continue;
        int v = b32_val(*in);
        if (v < 0) return -1;
        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_max) return -1;
            out[n++] = (uint8_t)((buf >> bits) & 0xFF);
        }
    }
    return (int)n;
}

static uint32_t hotp_raw(const uint8_t *key, size_t key_len, uint64_t counter) {
    uint8_t msg[8];
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }
    uint8_t hash[20];
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (!info) return 0;
    if (mbedtls_md_hmac(info, key, key_len, msg, sizeof(msg), hash) != 0) return 0;
    int off = hash[19] & 0x0F;
    uint32_t bin = ((uint32_t)(hash[off] & 0x7F) << 24) |
                   ((uint32_t)hash[off + 1] << 16) |
                   ((uint32_t)hash[off + 2] << 8) |
                   (uint32_t)hash[off + 3];
    uint32_t mod = 1;
    for (int i = 0; i < TOTP_DIGITS; i++) mod *= 10;
    return bin % mod;
}

static esp_err_t save_all(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, NVS_KEY, s_acc, sizeof(s_acc));
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static void normalize_acc(void) {
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        if (!s_acc[i].used) continue;
        if (s_acc[i].kind != OTP_KIND_HOTP) s_acc[i].kind = OTP_KIND_TOTP;
    }
}

static void load_all(void) {
    memset(s_acc, 0, sizeof(s_acc));
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;

    size_t sz = sizeof(s_acc);
    if (nvs_get_blob(h, NVS_KEY, s_acc, &sz) == ESP_OK) {
        nvs_close(h);
        normalize_acc();
        return;
    }

    /* Migrate legacy 8-slot blob */
    totp_account_t legacy[TOTP_LEGACY_MAX];
    memset(legacy, 0, sizeof(legacy));
    sz = sizeof(legacy);
    if (nvs_get_blob(h, NVS_KEY_LEGACY, legacy, &sz) == ESP_OK) {
        size_t n = sz / sizeof(totp_account_t);
        if (n > TOTP_LEGACY_MAX) n = TOTP_LEGACY_MAX;
        for (size_t i = 0; i < n; i++) s_acc[i] = legacy[i];
        ESP_LOGI(TAG, "migrated %u OTP accounts to %d-slot store", (unsigned)n, TOTP_MAX_ACCOUNTS);
    }
    nvs_close(h);
    normalize_acc();
}

static int find_free_slot(void) {
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        if (!s_acc[i].used) return i;
    }
    return -1;
}

static esp_err_t add_common(otp_kind_t kind, const char *name, const char *base32_secret,
                            uint64_t start_counter) {
    if (!s_ready || !name || !base32_secret || !name[0] || !base32_secret[0])
        return ESP_ERR_INVALID_ARG;
    int slot = find_free_slot();
    if (slot < 0) return ESP_ERR_NO_MEM;

    uint8_t sec[TOTP_SECRET_MAX];
    int slen = base32_decode(base32_secret, sec, sizeof(sec));
    if (slen < 10) return ESP_ERR_INVALID_ARG;

    memset(&s_acc[slot], 0, sizeof(s_acc[slot]));
    strncpy(s_acc[slot].name, name, TOTP_NAME_LEN - 1);
    memcpy(s_acc[slot].secret, sec, (size_t)slen);
    s_acc[slot].secret_len = (uint8_t)slen;
    s_acc[slot].kind = (uint8_t)kind;
    s_acc[slot].counter = start_counter;
    s_acc[slot].used = true;
    return save_all();
}

esp_err_t totp_store_init(void) {
    load_all();
    s_ready = true;
    time_t now = time(NULL);
    s_time_set = (now > 1700000000);
    /* Persist under new key so next boot does not re-migrate */
    if (totp_store_count() > 0) (void)save_all();
    ESP_LOGI(TAG, "OTP store ready, max=%d used=%d time_set=%d",
             TOTP_MAX_ACCOUNTS, totp_store_count(), (int)s_time_set);
    return ESP_OK;
}

int totp_store_count(void) {
    int n = 0;
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) if (s_acc[i].used) n++;
    return n;
}

bool totp_store_get(int idx, totp_account_t *out) {
    if (!out || idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) return false;
    *out = s_acc[idx];
    return true;
}

esp_err_t totp_store_add(const char *name, const char *base32_secret) {
    return add_common(OTP_KIND_TOTP, name, base32_secret, 0);
}

esp_err_t hotp_store_add(const char *name, const char *base32_secret, uint64_t start_counter) {
    return add_common(OTP_KIND_HOTP, name, base32_secret, start_counter);
}

esp_err_t totp_store_del(int idx) {
    if (idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) return ESP_ERR_NOT_FOUND;
    memset(&s_acc[idx], 0, sizeof(s_acc[idx]));
    return save_all();
}

esp_err_t totp_store_clear(void) {
    memset(s_acc, 0, sizeof(s_acc));
    return save_all();
}

int totp_code_now(const totp_account_t *acc, int64_t unix_sec) {
    if (!acc || !acc->used || acc->secret_len == 0) return -1;
    if (acc->kind == OTP_KIND_HOTP) return hotp_code(acc);
    if (unix_sec < 0) return -1;
    uint64_t counter = (uint64_t)unix_sec / TOTP_PERIOD_SEC;
    return (int)hotp_raw(acc->secret, acc->secret_len, counter);
}

int hotp_code(const totp_account_t *acc) {
    if (!acc || !acc->used || acc->secret_len == 0 || acc->kind != OTP_KIND_HOTP) return -1;
    return (int)hotp_raw(acc->secret, acc->secret_len, acc->counter);
}

int hotp_advance(int idx) {
    if (idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) return -1;
    if (s_acc[idx].kind != OTP_KIND_HOTP) return -1;
    s_acc[idx].counter++;
    if (save_all() != ESP_OK) return -1;
    return (int)hotp_raw(s_acc[idx].secret, s_acc[idx].secret_len, s_acc[idx].counter);
}

int totp_seconds_left(int64_t unix_sec) {
    if (unix_sec < 0) return 0;
    int rem = TOTP_PERIOD_SEC - (int)(unix_sec % TOTP_PERIOD_SEC);
    return rem == 0 ? TOTP_PERIOD_SEC : rem;
}

bool totp_time_is_set(void) { return s_time_set; }

static esp_err_t time_set_common(int64_t unix_sec, bool persist_rtc) {
    if (unix_sec < 1700000000) return ESP_ERR_INVALID_ARG;
    struct timeval tv = {.tv_sec = (time_t)unix_sec, .tv_usec = 0};
    if (settimeofday(&tv, NULL) != 0) return ESP_FAIL;
    s_time_set = true;
    ESP_LOGI(TAG, "wall clock set to %lld%s", (long long)unix_sec,
             persist_rtc ? "" : " (from CMOS)");
    if (persist_rtc && ds3231_ready()) {
        esp_err_t e = ds3231_set_unix(unix_sec);
        if (e != ESP_OK) ESP_LOGW(TAG, "CMOS save failed (%s)", esp_err_to_name(e));
    }
    return ESP_OK;
}

esp_err_t totp_time_set_unix(int64_t unix_sec) {
    return time_set_common(unix_sec, true);
}

esp_err_t totp_time_set_unix_from_rtc(int64_t unix_sec) {
    return time_set_common(unix_sec, false);
}

int64_t totp_time_unix(void) {
    return (int64_t)time(NULL);
}
