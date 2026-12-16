#include "esp_heap_caps.h"
#include "esp_attr.h"
#include "totp.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "ds3231.h"
#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/md.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "fk_secure.h"

static const char *TAG = "totp";
static const char *NVS_NS = "totp";
static const char *NVS_KEY = "acc30"; /* 30 slots; migrates acc25 then acc2 */
static const char *NVS_LBL = "lbl30"; /* issuer/account sidecar; not part of acc30 */
static const char *NVS_KEY_PREV = "acc25";
#define TOTP_PREV_MAX 25
static const char *NVS_KEY_LEGACY = "acc2";
#define TOTP_LEGACY_MAX 8
/* Legacy (main NVS) store holds 30 slots. SUR-65: the live store is the
 * dedicated "otpstore" NVS partition with TOTP_MAX_ACCOUNTS (70) slots. The
 * legacy keys are left in place after the one-time migration (cleanup later). */
#define TOTP_LEGACY30 30
static const char *OTP_PART = "otpstore";
static const char *OS_KEY = "acc70";
static const char *OS_LBL = "lbl70";
static const char *OS_MIG = "mig";   /* u8 1 = legacy data copied and verified */
static bool s_use_os;                 /* save_all() target: otpstore (true) or legacy NVS */
/* SUR-57: secrets blob sealed with the chip data key. "seal" marker in otpstore/totp:
 * 0 plain acc70, 1 sealed acc70s verified (acc70 kept), 2 sealed only (acc70 erased on the
 * boot after the copy was made). */
static const char *OS_KEY_SEALED = "acc70s";
static uint8_t s_otp_seal;
static bool s_otp_seal_broken;        /* marker 2 but unreadable: block all writes */
static int s_max_slots = TOTP_LEGACY30;

static totp_account_t s_acc[TOTP_MAX_ACCOUNTS];
/* Labels (no secrets) live in PSRAM; secrets (s_acc) stay in internal RAM. */
EXT_RAM_BSS_ATTR static totp_label_t s_lbl[TOTP_MAX_ACCOUNTS];
static bool s_ready;
static bool s_time_set;
static uint32_t s_lbl_rev;
static bool s_lbl_loaded;
static size_t s_lbl_nvs_size;
static esp_err_t s_lbl_nvs_err = ESP_ERR_NOT_FOUND;
static bool s_acc_migrated;

/* OTP slots are touched by the FIDO loop, the UART link, web admin and the lab
 * console tasks. One recursive mutex serialises every public store function. */
static SemaphoreHandle_t s_store_mu;
static portMUX_TYPE s_store_mu_init = portMUX_INITIALIZER_UNLOCKED;
static void store_lock(void) {
    if (!s_store_mu) {
        SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
        portENTER_CRITICAL(&s_store_mu_init);
        if (!s_store_mu) { s_store_mu = fresh; fresh = NULL; }
        portEXIT_CRITICAL(&s_store_mu_init);
        if (fresh) vSemaphoreDelete(fresh);
    }
    if (s_store_mu) xSemaphoreTakeRecursive(s_store_mu, portMAX_DELAY);
}
static void store_unlock(void) {
    if (s_store_mu) xSemaphoreGiveRecursive(s_store_mu);
}
static bool totp_store_get_label_locked(int idx, totp_label_t *out);

bool totp_store_quiesce(uint32_t ms) {
    if (!s_store_mu) store_lock(), store_unlock(); /* lazy-create */
    return s_store_mu && xSemaphoreTakeRecursive(s_store_mu, pdMS_TO_TICKS(ms)) == pdTRUE;
}

uint32_t totp_store_label_rev(void) { store_lock(); uint32_t r = s_lbl_rev; store_unlock(); return r; }

__attribute__((unused)) static char fl_ch(const char *s, size_t n, int last) {
    if (!s || n == 0) return '-';
    return s[last ? (n - 1) : 0];
}

void totp_store_log_labels(void) {
    store_lock();
    int used = 0, with_iss = 0, with_acc = 0, long_lbl = 0, short_only = 0;
    ESP_LOGI(TAG,
             "lbl sizeof acc=%u acc30=%u lbl=%u lbl30=%u nvs_lbl=%u err=%s loaded=%d migrated=%d",
             (unsigned)sizeof(totp_account_t), (unsigned)sizeof(s_acc),
             (unsigned)sizeof(totp_label_t), (unsigned)sizeof(s_lbl),
             (unsigned)s_lbl_nvs_size, esp_err_to_name(s_lbl_nvs_err),
             (int)s_lbl_loaded, (int)s_acc_migrated);
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        if (!s_acc[i].used) continue;
        used++;
        const size_t nl = strnlen(s_acc[i].name, TOTP_NAME_LEN);
        const size_t il = strnlen(s_lbl[i].issuer, TOTP_ISSUER_LEN);
        const size_t al = strnlen(s_lbl[i].account, TOTP_ACCOUNT_LEN);
        if (il) with_iss++;
        if (al) with_acc++;
        if (il > 15 || al > 15) long_lbl++;
        if (!il && al <= 15) short_only++;
        /* SUR-63: lengths only (no characters of account names). */
        ESP_LOGI(TAG, "lbl i=%d name=%u iss=%u acc=%u", i, (unsigned)nl, (unsigned)il, (unsigned)al);
    }
    ESP_LOGI(TAG, "lbl summary used=%d issuer=%d account=%d long=%d short_only=%d",
             used, with_iss, with_acc, long_lbl, short_only);
    store_unlock();
}

static void bump_label_rev(void) { s_lbl_rev++; }
static esp_err_t save_all(void);

static void copy_z(char *dst, size_t dst_len, const char *src) {
    if (!dst || dst_len == 0) return;
    memset(dst, 0, dst_len);
    if (src && src[0]) strncpy(dst, src, dst_len - 1);
}

static void fill_short_name(char *dst, const char *issuer, const char *account, const char *fallback) {
    memset(dst, 0, TOTP_NAME_LEN);
    const char *src = (account && account[0]) ? account
                     : (issuer && issuer[0]) ? issuer
                     : (fallback && fallback[0]) ? fallback : "Account";
    strncpy(dst, src, TOTP_NAME_LEN - 1);
}

static void default_label(totp_label_t *l) {
    memset(l, 0, sizeof(*l));
    l->digits = TOTP_DIGITS;
    l->algo = 0;
    l->period = TOTP_PERIOD_SEC;
}

void totp_format_heading(const totp_account_t *acc, const totp_label_t *lbl,
                         char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = 0;
    const char *issuer = (lbl && lbl->issuer[0]) ? lbl->issuer : "";
    const char *account = (lbl && lbl->account[0]) ? lbl->account : "";
    const char *name = (acc && acc->name[0]) ? acc->name : "";
    if (issuer[0] && account[0])
        snprintf(out, out_len, "%s · %s", issuer, account);
    else if (issuer[0])
        snprintf(out, out_len, "%s", issuer);
    else if (account[0])
        snprintf(out, out_len, "%s", account);
    else if (name[0])
        snprintf(out, out_len, "%s", name);
}

bool totp_store_get_label(int idx, totp_label_t *out) {
    store_lock();
    bool r = totp_store_get_label_locked(idx, out);
    store_unlock();
    return r;
}
static bool totp_store_get_label_locked(int idx, totp_label_t *out) {
    if (!out || idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) return false;
    *out = s_lbl[idx];
    if (!out->digits) out->digits = TOTP_DIGITS;
    if (!out->period) out->period = TOTP_PERIOD_SEC;
    if (!out->issuer[0] && !out->account[0] && s_acc[idx].name[0])
        copy_z(out->account, sizeof(out->account), s_acc[idx].name);
    return true;
}

esp_err_t totp_store_set_label(int idx, const char *issuer, const char *account)
{
    store_lock();
    if (!s_ready || idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) {
        store_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    if ((!issuer || !issuer[0]) && (!account || !account[0])) {
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }
    totp_label_t old_lbl = s_lbl[idx];
    totp_account_t old_acc = s_acc[idx];

    if (!s_lbl[idx].digits) s_lbl[idx].digits = TOTP_DIGITS;
    if (!s_lbl[idx].period && s_acc[idx].kind != OTP_KIND_HOTP)
        s_lbl[idx].period = TOTP_PERIOD_SEC;
    memset(s_lbl[idx].issuer, 0, sizeof(s_lbl[idx].issuer));
    memset(s_lbl[idx].account, 0, sizeof(s_lbl[idx].account));
    copy_z(s_lbl[idx].issuer, sizeof(s_lbl[idx].issuer), issuer);
    copy_z(s_lbl[idx].account, sizeof(s_lbl[idx].account), account);
    fill_short_name(s_acc[idx].name, s_lbl[idx].issuer, s_lbl[idx].account,
                    s_acc[idx].name);
    esp_err_t err = save_all();
    if (err != ESP_OK) {
        s_lbl[idx] = old_lbl;
        s_acc[idx] = old_acc;
    }
    if (err == ESP_OK) {
        bump_label_rev();
        ESP_LOGI(TAG, "label set i=%d iss=%u acc=%u", idx,
                 (unsigned)strnlen(s_lbl[idx].issuer, TOTP_ISSUER_LEN),
                 (unsigned)strnlen(s_lbl[idx].account, TOTP_ACCOUNT_LEN));
    }
    store_unlock();
    return err;
}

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

static esp_err_t save_legacy(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "nvs open for save failed %s", esp_err_to_name(e));
        return e;
    }
    e = nvs_set_blob(h, NVS_KEY, s_acc, sizeof(totp_account_t) * TOTP_LEGACY30);
    if (e != ESP_OK) ESP_LOGE(TAG, "acc30 write failed %s", esp_err_to_name(e));
    if (e == ESP_OK) {
        e = nvs_set_blob(h, NVS_LBL, s_lbl, sizeof(totp_label_t) * TOTP_LEGACY30);
        if (e != ESP_OK) ESP_LOGE(TAG, "lbl30 write failed %s", esp_err_to_name(e));
    }
    if (e == ESP_OK) e = nvs_commit(h);
    if (e != ESP_OK) ESP_LOGE(TAG, "otp store save failed %s", esp_err_to_name(e));
    nvs_close(h);
    return e;
}

static esp_err_t save_otpstore(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open_from_partition(OTP_PART, NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "otpstore open for save failed %s", esp_err_to_name(e));
        return e;
    }
    if (s_otp_seal_broken) {
        nvs_close(h);
        ESP_LOGE(TAG, "otpstore save refused: sealed codes unreadable (chip problem)");
        return ESP_ERR_INVALID_STATE;
    }
    if (s_otp_seal >= 1 && fk_seal_ready()) {
        e = fk_seal_write(h, OS_KEY_SEALED, s_acc, sizeof(s_acc));
        if (e != ESP_OK) ESP_LOGE(TAG, "acc70s write failed %s", esp_err_to_name(e));
    } else {
        e = nvs_set_blob(h, OS_KEY, s_acc, sizeof(s_acc));
        if (e != ESP_OK) ESP_LOGE(TAG, "acc70 write failed %s", esp_err_to_name(e));
    }
    if (e == ESP_OK) {
        e = nvs_set_blob(h, OS_LBL, s_lbl, sizeof(s_lbl));
        if (e != ESP_OK) ESP_LOGE(TAG, "lbl70 write failed %s", esp_err_to_name(e));
    }
    if (e == ESP_OK) e = nvs_commit(h);
    if (e != ESP_OK) ESP_LOGE(TAG, "otpstore save failed %s", esp_err_to_name(e));
    nvs_close(h);
    return e;
}

static esp_err_t save_all(void) {
    return s_use_os ? save_otpstore() : save_legacy();
}

static void normalize_acc(void) {
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        if (!s_acc[i].used) continue;
        if (s_acc[i].kind != OTP_KIND_HOTP) s_acc[i].kind = OTP_KIND_TOTP;
        /* A corrupt blob could carry an out-of-range length: drop the slot. */
        if (s_acc[i].secret_len == 0 || s_acc[i].secret_len > TOTP_SECRET_MAX) {
            mbedtls_platform_zeroize(&s_acc[i], sizeof(s_acc[i]));
            s_acc[i].used = false;
        }
    }
}

static void load_all(void) {
    memset(s_acc, 0, sizeof(s_acc));
    memset(s_lbl, 0, sizeof(s_lbl));
    s_lbl_loaded = false;
    s_lbl_nvs_size = 0;
    s_lbl_nvs_err = ESP_ERR_NOT_FOUND;
    s_acc_migrated = false;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;

    size_t sz = sizeof(totp_account_t) * TOTP_LEGACY30;
    bool got_acc = (nvs_get_blob(h, NVS_KEY, s_acc, &sz) == ESP_OK);

    s_lbl_nvs_size = 0;
    s_lbl_nvs_err = nvs_get_blob(h, NVS_LBL, NULL, &s_lbl_nvs_size);
    if (s_lbl_nvs_err == ESP_OK || s_lbl_nvs_err == ESP_ERR_NVS_INVALID_LENGTH) {
        sz = sizeof(totp_label_t) * TOTP_LEGACY30;
        s_lbl_nvs_err = nvs_get_blob(h, NVS_LBL, s_lbl, &sz);
        s_lbl_loaded = (s_lbl_nvs_err == ESP_OK);
        if (s_lbl_loaded) s_lbl_nvs_size = sz;
        if (s_lbl_loaded && sz != sizeof(totp_label_t) * TOTP_LEGACY30)
            ESP_LOGW(TAG, "lbl30 blob %u bytes, expected %u",
                     (unsigned)sz, (unsigned)(sizeof(totp_label_t) * TOTP_LEGACY30));
    }
    if (!s_lbl_loaded)
        memset(s_lbl, 0, sizeof(s_lbl));

    if (got_acc) {
        nvs_close(h);
        normalize_acc();
        return;
    }

    /* Migrate previous 25-slot blob, then the original 8-slot blob. */
    totp_account_t prev[TOTP_PREV_MAX];
    memset(prev, 0, sizeof(prev));
    sz = sizeof(prev);
    if (nvs_get_blob(h, NVS_KEY_PREV, prev, &sz) == ESP_OK) {
        size_t n = sz / sizeof(totp_account_t);
        if (n > TOTP_PREV_MAX) n = TOTP_PREV_MAX;
        for (size_t i = 0; i < n; i++) s_acc[i] = prev[i];
        ESP_LOGI(TAG, "migrated %u OTP accounts from 25-slot store", (unsigned)n);
        s_acc_migrated = true;
    } else {
        totp_account_t legacy[TOTP_LEGACY_MAX];
        memset(legacy, 0, sizeof(legacy));
        sz = sizeof(legacy);
        if (nvs_get_blob(h, NVS_KEY_LEGACY, legacy, &sz) == ESP_OK) {
            size_t n = sz / sizeof(totp_account_t);
            if (n > TOTP_LEGACY_MAX) n = TOTP_LEGACY_MAX;
            for (size_t i = 0; i < n; i++) s_acc[i] = legacy[i];
            ESP_LOGI(TAG, "migrated %u OTP accounts from 8-slot store", (unsigned)n);
            s_acc_migrated = true;
        }
    }
    nvs_close(h);
    normalize_acc();
}

static int find_free_slot(void) {
    for (int i = 0; i < s_max_slots && i < TOTP_MAX_ACCOUNTS; i++) {
        if (!s_acc[i].used) return i;
    }
    return -1;
}

static esp_err_t add_common(otp_kind_t kind, const char *name, const char *base32_secret,
                            const char *issuer, const char *account,
                            uint8_t digits, uint16_t period, uint64_t start_counter) {
    store_lock();
    if (!s_ready || !base32_secret || !base32_secret[0]) {
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }
    if ((!name || !name[0]) && (!account || !account[0]) && (!issuer || !issuer[0])) {
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }
    int slot = find_free_slot();
    if (slot < 0) {
        store_unlock();
        return ESP_ERR_NO_MEM;
    }

    uint8_t sec[TOTP_SECRET_MAX];
    int slen = base32_decode(base32_secret, sec, sizeof(sec));
    if (slen < 10) {
        mbedtls_platform_zeroize(sec, sizeof(sec));
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }

    if (digits && digits != TOTP_DIGITS) {
        mbedtls_platform_zeroize(sec, sizeof(sec));
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }
    if (kind == OTP_KIND_TOTP && period && period != TOTP_PERIOD_SEC) {
        mbedtls_platform_zeroize(sec, sizeof(sec));
        store_unlock();
        return ESP_ERR_INVALID_ARG;
    }

    memset(&s_acc[slot], 0, sizeof(s_acc[slot]));
    default_label(&s_lbl[slot]);
    copy_z(s_lbl[slot].issuer, sizeof(s_lbl[slot].issuer), issuer);
    copy_z(s_lbl[slot].account, sizeof(s_lbl[slot].account), account);
    if (!s_lbl[slot].account[0] && name && name[0])
        copy_z(s_lbl[slot].account, sizeof(s_lbl[slot].account), name);
    s_lbl[slot].digits = TOTP_DIGITS;
    s_lbl[slot].period = (kind == OTP_KIND_HOTP) ? 0 : TOTP_PERIOD_SEC;
    fill_short_name(s_acc[slot].name, s_lbl[slot].issuer, s_lbl[slot].account, name);
    memcpy(s_acc[slot].secret, sec, (size_t)slen);
    mbedtls_platform_zeroize(sec, sizeof(sec));
    s_acc[slot].secret_len = (uint8_t)slen;
    s_acc[slot].kind = (uint8_t)kind;
    s_acc[slot].counter = start_counter;
    s_acc[slot].used = true;
    esp_err_t err = save_all();
    if (err == ESP_OK) bump_label_rev();
    else {
        /* Keep RAM and NVS consistent. */
        memset(&s_acc[slot], 0, sizeof(s_acc[slot]));
        memset(&s_lbl[slot], 0, sizeof(s_lbl[slot]));
    }
    mbedtls_platform_zeroize(sec, sizeof(sec));
    store_unlock();
    return err;
}

static int used_count(void) {
    int n = 0;
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) if (s_acc[i].used) n++;
    return n;
}

/* Read acc70/lbl70 from otpstore into the given buffers. */
static esp_err_t os_read(nvs_handle_t h, totp_account_t *acc, totp_label_t *lbl,
                         size_t *acc_sz, size_t *lbl_sz) {
    *acc_sz = sizeof(s_acc);
    esp_err_t e = nvs_get_blob(h, OS_KEY, acc, acc_sz);
    if (e != ESP_OK) return e;
    *lbl_sz = sizeof(s_lbl);
    return nvs_get_blob(h, OS_LBL, lbl, lbl_sz);
}

/* Seal attach, called with otpstore open and s_acc loaded from acc70 (if present). */
static void otp_seal_attach(nvs_handle_t h) {
    uint8_t st = 0;
    (void)nvs_get_u8(h, "seal", &st);
    totp_account_t *a = heap_caps_calloc(1, sizeof(s_acc), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!a) {
        ESP_LOGE(TAG, "otp seal: no RAM");
        if (st >= 2) s_otp_seal_broken = true;
        return;
    }
    size_t n = 0;
    esp_err_t e;
    if (st >= 1) {
        e = fk_seal_read(h, OS_KEY_SEALED, a, sizeof(s_acc), &n);
        if (e == ESP_OK && n == sizeof(s_acc)) {
            memcpy(s_acc, a, sizeof(s_acc));
            normalize_acc();
            s_otp_seal = st;
            if (st == 1) {
                esp_err_t x = nvs_erase_key(h, OS_KEY);
                if (x == ESP_ERR_NVS_NOT_FOUND) x = ESP_OK;
                if (x == ESP_OK) x = nvs_set_u8(h, "seal", 2);
                if (x == ESP_OK) x = nvs_commit(h);
                if (x == ESP_OK) {
                    s_otp_seal = 2;
                    ESP_LOGW(TAG, "otp seal: sealed copy confirmed after reboot, plain acc70 erased");
                }
            }
            ESP_LOGI(TAG, "otp seal: active (marker %u), used=%d", (unsigned)s_otp_seal, used_count());
        } else if (st == 1) {
            (void)nvs_erase_key(h, OS_KEY_SEALED);
            (void)nvs_set_u8(h, "seal", 0);
            (void)nvs_commit(h);
            ESP_LOGE(TAG, "otp seal: sealed copy unreadable (%s); plain acc70 kept, will retry", esp_err_to_name(e));
        } else {
            s_otp_seal_broken = true;
            memset(s_acc, 0, sizeof(s_acc));
            ESP_LOGE(TAG, "otp seal: sealed codes unreadable (%s): chip problem, codes unavailable, writes blocked",
                     esp_err_to_name(e));
        }
        goto out;
    }
    if (!fk_seal_ready()) goto out;
    e = fk_seal_write(h, OS_KEY_SEALED, s_acc, sizeof(s_acc));
    if (e == ESP_OK) e = nvs_commit(h);
    if (e == ESP_OK) e = fk_seal_read(h, OS_KEY_SEALED, a, sizeof(s_acc), &n);
    if (e == ESP_OK && (n != sizeof(s_acc) || memcmp(a, s_acc, sizeof(s_acc)) != 0)) e = ESP_ERR_INVALID_CRC;
    if (e == ESP_OK) e = nvs_set_u8(h, "seal", 1);
    if (e == ESP_OK) e = nvs_commit(h);
    if (e == ESP_OK) {
        s_otp_seal = 1;
        ESP_LOGW(TAG, "otp seal: %d accounts sealed and verified; plain acc70 kept until next boot", used_count());
    } else {
        ESP_LOGE(TAG, "otp seal: migration failed (%s); plain storage kept", esp_err_to_name(e));
    }
out:
    mbedtls_platform_zeroize(a, sizeof(s_acc));
    heap_caps_free(a);
}

/* SUR-65 one-time migration, legacy NVS (acc30/lbl30) -> otpstore (acc70/lbl70).
 * Order: write both blobs + commit, read both back and compare, then set the
 * "mig" marker + commit. A power cut before the marker simply repeats the
 * migration from the untouched legacy keys on the next boot; after the marker
 * otpstore is the only live store. The legacy keys are never written here. */
static void otpstore_attach(void) {
    s_use_os = false;
    s_max_slots = TOTP_LEGACY30;
    /* Stage A: nvs_stagea_init() already opened "otpstore" as an encrypted partition,
     * so this call only finds the existing instance (it never re-inits it as plaintext). */
    esp_err_t e = nvs_flash_init_partition(OTP_PART);
    if (e != ESP_OK) {
        /* Never auto-erase: stay on the legacy store (30 slots). */
        ESP_LOGE(TAG, "otpstore init failed (%s): using legacy store, 30 slots", esp_err_to_name(e));
        return;
    }
    nvs_handle_t h;
    e = nvs_open_from_partition(OTP_PART, NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "otpstore open failed (%s): using legacy store", esp_err_to_name(e));
        return;
    }
    uint8_t mig = 0;
    (void)nvs_get_u8(h, OS_MIG, &mig);

    /* Internal RAM only for the secret blob read-back. Labels may sit in PSRAM. */
    totp_account_t *rb_acc = heap_caps_calloc(1, sizeof(s_acc), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    totp_label_t *rb_lbl = heap_caps_calloc(1, sizeof(s_lbl), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!rb_lbl) rb_lbl = heap_caps_calloc(1, sizeof(s_lbl), MALLOC_CAP_8BIT);
    if (!rb_acc || !rb_lbl) {
        ESP_LOGE(TAG, "otpstore: no RAM for read-back; using legacy store");
        goto out;
    }
    size_t asz = 0, lsz = 0;
    if (mig == 1) {
        e = os_read(h, rb_acc, rb_lbl, &asz, &lsz);
        if (e == ESP_ERR_NVS_NOT_FOUND) {
            /* Sealed-only store (seal marker 2): acc70 is gone, labels still plain. */
            uint8_t st = 0;
            (void)nvs_get_u8(h, "seal", &st);
            if (st >= 2) {
                memset(rb_acc, 0, sizeof(s_acc));
                asz = sizeof(s_acc);
                lsz = sizeof(s_lbl);
                e = nvs_get_blob(h, OS_LBL, rb_lbl, &lsz);
            }
        }
        if (e == ESP_OK) {
            memcpy(s_acc, rb_acc, sizeof(s_acc));
            memset(s_lbl, 0, sizeof(s_lbl));
            memcpy(s_lbl, rb_lbl, lsz < sizeof(s_lbl) ? lsz : sizeof(s_lbl));
            s_lbl_loaded = true;
            s_lbl_nvs_err = ESP_OK;
            s_lbl_nvs_size = lsz;
            normalize_acc();
            s_use_os = true;
            s_max_slots = TOTP_MAX_ACCOUNTS;
            ESP_LOGI(TAG, "otpstore active (migrated earlier): used=%d acc=%u B lbl=%u B",
                     used_count(), (unsigned)asz, (unsigned)lsz);
            otp_seal_attach(h);
        } else {
            /* Marker set but data unreadable: do not overwrite anything. */
            ESP_LOGE(TAG, "otpstore marked migrated but read failed (%s); legacy store used, NO writes to otpstore",
                     esp_err_to_name(e));
        }
        goto out;
    }

    const int legacy_used = used_count();
    e = nvs_set_blob(h, OS_KEY, s_acc, sizeof(s_acc));
    if (e == ESP_OK) e = nvs_set_blob(h, OS_LBL, s_lbl, sizeof(s_lbl));
    if (e == ESP_OK) e = nvs_commit(h);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "otpstore migration write failed (%s); legacy store kept", esp_err_to_name(e));
        goto out;
    }
    e = os_read(h, rb_acc, rb_lbl, &asz, &lsz);
    const bool same = (e == ESP_OK) && asz == sizeof(s_acc) && lsz == sizeof(s_lbl) &&
                      memcmp(rb_acc, s_acc, sizeof(s_acc)) == 0 &&
                      memcmp(rb_lbl, s_lbl, sizeof(s_lbl)) == 0;
    if (!same) {
        ESP_LOGE(TAG, "otpstore migration verify FAILED (%s); legacy store kept", esp_err_to_name(e));
        goto out;
    }
    e = nvs_set_u8(h, OS_MIG, 1);
    if (e == ESP_OK) e = nvs_commit(h);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "otpstore marker write failed (%s); legacy store kept, retry next boot", esp_err_to_name(e));
        goto out;
    }
    s_use_os = true;
    s_max_slots = TOTP_MAX_ACCOUNTS;
    s_acc_migrated = false; /* nothing left to persist in the legacy store */
    ESP_LOGW(TAG, "otpstore migration done: %d accounts copied+verified (acc=%u B lbl=%u B); legacy keys kept",
             legacy_used, (unsigned)asz, (unsigned)lsz);
    otp_seal_attach(h);
out:
    if (rb_acc) { mbedtls_platform_zeroize(rb_acc, sizeof(s_acc)); heap_caps_free(rb_acc); }
    if (rb_lbl) { mbedtls_platform_zeroize(rb_lbl, sizeof(s_lbl)); heap_caps_free(rb_lbl); }
    nvs_close(h);
}

esp_err_t totp_store_init(void) {
    store_lock();
    load_all();          /* legacy store (30 slots) into RAM */
    otpstore_attach();   /* switch to otpstore, migrating once if needed */
    s_ready = true;
    time_t now = time(NULL);
    s_time_set = (now > 1700000000);
    /* Legacy only: rewrite NVS after a slot-count migration. A failed lbl30
     * read must not be followed by save_all() of empty labels. */
    if (s_acc_migrated && !s_use_os) {
        esp_err_t e = save_all();
        ESP_LOGI(TAG, "migration persist %s", esp_err_to_name(e));
    }
    totp_store_log_labels();
    ESP_LOGI(TAG, "OTP store ready, store=%s max=%d used=%d time_set=%d lbl_loaded=%d",
             s_use_os ? "otpstore" : "legacy", s_max_slots, used_count(), (int)s_time_set,
             (int)s_lbl_loaded);
    store_unlock();
    return ESP_OK;
}

int totp_store_max(void) { return s_max_slots; }

int totp_store_count(void) {
    store_lock();
    int n = 0;
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) if (s_acc[i].used) n++;
    store_unlock();
    return n;
}

bool totp_store_get(int idx, totp_account_t *out) {
    store_lock();
    bool ok = out && idx >= 0 && idx < TOTP_MAX_ACCOUNTS && s_acc[idx].used;
    if (ok) *out = s_acc[idx];
    store_unlock();
    return ok;
}

esp_err_t totp_store_add(const char *name, const char *base32_secret) {
    return add_common(OTP_KIND_TOTP, name, base32_secret, NULL, NULL, TOTP_DIGITS, TOTP_PERIOD_SEC, 0);
}

esp_err_t hotp_store_add(const char *name, const char *base32_secret, uint64_t start_counter) {
    return add_common(OTP_KIND_HOTP, name, base32_secret, NULL, NULL, TOTP_DIGITS, 0, start_counter);
}

esp_err_t totp_store_add_ex(const char *name, const char *base32_secret,
                            const char *issuer, const char *account,
                            otp_kind_t kind, uint8_t digits, uint16_t period,
                            uint64_t start_counter) {
    return add_common(kind, name, base32_secret, issuer, account, digits, period, start_counter);
}

esp_err_t totp_store_del(int idx) {
    store_lock();
    if (idx < 0 || idx >= TOTP_MAX_ACCOUNTS || !s_acc[idx].used) {
        store_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    totp_account_t old_acc = s_acc[idx];
    totp_label_t old_lbl = s_lbl[idx];
    memset(&s_acc[idx], 0, sizeof(s_acc[idx]));
    memset(&s_lbl[idx], 0, sizeof(s_lbl[idx]));
    esp_err_t err = save_all();
    if (err == ESP_OK) bump_label_rev();
    else {
        s_acc[idx] = old_acc;
        s_lbl[idx] = old_lbl;
    }
    mbedtls_platform_zeroize(&old_acc, sizeof(old_acc));
    store_unlock();
    return err;
}

esp_err_t totp_store_clear(void) {
    /* Rollback copies only live during the clear (was 5.9 KB of permanent RAM). */
    totp_account_t *old_acc = heap_caps_calloc(1, sizeof(s_acc), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    totp_label_t *old_lbl = heap_caps_calloc(1, sizeof(s_lbl), MALLOC_CAP_8BIT);
    if (!old_acc || !old_lbl) {
        heap_caps_free(old_acc);
        heap_caps_free(old_lbl);
        return ESP_ERR_NO_MEM;
    }
    store_lock();
    memcpy(old_acc, s_acc, sizeof(s_acc));
    memcpy(old_lbl, s_lbl, sizeof(s_lbl));
    memset(s_acc, 0, sizeof(s_acc));
    memset(s_lbl, 0, sizeof(s_lbl));
    esp_err_t err = save_all();
    if (err == ESP_OK) bump_label_rev();
    else {
        memcpy(s_acc, old_acc, sizeof(s_acc));
        memcpy(s_lbl, old_lbl, sizeof(s_lbl));
    }
    mbedtls_platform_zeroize(old_acc, sizeof(s_acc));
    mbedtls_platform_zeroize(old_lbl, sizeof(s_lbl));
    store_unlock();
    heap_caps_free(old_acc);
    heap_caps_free(old_lbl);
    return err;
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
    store_lock();
    int r = -1;
    if (idx >= 0 && idx < TOTP_MAX_ACCOUNTS && s_acc[idx].used &&
        s_acc[idx].kind == OTP_KIND_HOTP) {
        s_acc[idx].counter++;
        if (save_all() != ESP_OK) s_acc[idx].counter--;
        else r = (int)hotp_raw(s_acc[idx].secret, s_acc[idx].secret_len, s_acc[idx].counter);
    }
    store_unlock();
    return r;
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
