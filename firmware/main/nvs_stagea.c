/*
 * Stage A: NVS encryption (HMAC scheme, key in eFuse BLOCK_KEY5) and the one-time
 * copy of the plaintext partitions into the encrypted ones.
 *
 *   nvs_old  (0x9000,   plaintext) -> nvs      (0x880000, encrypted)
 *   otp_old  (0x210000, plaintext) -> otpstore (0x890000, encrypted)
 *
 * Power-cut safety: the plaintext partitions are only read. Every entry is copied,
 * then every entry is read back from both sides and compared. Only when both
 * partitions verify is the marker fk_mig/done written into the encrypted nvs.
 * A power cut before the marker repeats the copy on the next boot (re-writing an
 * identical value is harmless). After the marker the plaintext partitions are
 * never opened again; erasing them is a separate, later cleanup step.
 * The legacy plaintext TOTP keys (totp/acc30, lbl30, acc25, acc2) are not copied
 * when otp_old already holds the migrated 70-slot store.
 * Nothing secret is logged: only counts, sizes and presence flags.
 */
#include <string.h>
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_efuse.h"
#include "esp_partition.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "mbedtls/platform_util.h"
#include "totp.h"
#include "nvs_stagea.h"

#if !defined(CONFIG_NVS_ENCRYPTION) || !defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
#error "Stage A requires NVS encryption with the HMAC scheme"
#endif
#if CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID != 5
#error "Stage A expects the NVS HMAC key in eFuse BLOCK_KEY5"
#endif

static const char *TAG = "nvs_enc";

#define PART_NVS      "nvs"
#define PART_OTP      "otpstore"
#define PART_NVS_OLD  "nvs_old"
#define PART_OTP_OLD  "otp_old"
#define MIG_NS        "fk_mig"
#define MIG_DONE      "done"
#define MIG_N_NVS     "n_nvs"
#define MIG_N_OTP     "n_otp"
#define HMAC_BLK      EFUSE_BLK_KEY5

static bool hmac_key_present(void)
{
    return esp_efuse_get_key_purpose(HMAC_BLK) == ESP_EFUSE_KEY_PURPOSE_HMAC_UP;
}

static int free_key_blocks(void)
{
    int n = 0;
    for (int b = EFUSE_BLK_KEY0; b <= EFUSE_BLK_KEY5; b++)
        if (esp_efuse_key_block_unused((esp_efuse_block_t)b)) n++;
    return n;
}

static esp_err_t init_encrypted(void)
{
    const bool had_key = hmac_key_present();
    if (!had_key && !esp_efuse_key_block_unused(HMAC_BLK)) {
        ESP_LOGE(TAG, "eFuse BLOCK_KEY5 is in use and is not an HMAC key; refusing to continue");
        return ESP_ERR_INVALID_STATE;
    }
    /* Derives the NVS keys from the HMAC key; burns a random HMAC key into
     * BLOCK_KEY5 only if the block is still empty (first boot of Stage A). */
    esp_err_t e = nvs_flash_init();
    const bool have_key = hmac_key_present();
    ESP_LOGW(TAG, "HMAC key BLOCK_KEY5: %s; unused key blocks: %d",
             had_key ? "present (no burn)" : (have_key ? "burned on this boot" : "missing"),
             free_key_blocks());
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "encrypted nvs init failed (%s)", esp_err_to_name(e));
        return e;
    }
    nvs_sec_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    e = nvs_flash_read_security_cfg_v2(nvs_flash_get_default_security_scheme(), &cfg);
    if (e == ESP_OK) e = nvs_flash_secure_init_partition(PART_OTP, &cfg);
    mbedtls_platform_zeroize(&cfg, sizeof(cfg));
    if (e != ESP_OK) ESP_LOGE(TAG, "encrypted otpstore init failed (%s)", esp_err_to_name(e));
    return e;
}

static bool is_legacy_totp(const char *ns, const char *key)
{
    return strcmp(ns, "totp") == 0 &&
           (strcmp(key, "acc30") == 0 || strcmp(key, "lbl30") == 0 ||
            strcmp(key, "acc25") == 0 || strcmp(key, "acc2") == 0);
}

/* Strings and blobs: copy, or compare source with destination. */
static esp_err_t var_op(nvs_handle_t s, nvs_handle_t d, const char *k, bool str, bool verify)
{
    size_t n = 0;
    esp_err_t e = str ? nvs_get_str(s, k, NULL, &n) : nvs_get_blob(s, k, NULL, &n);
    if (e != ESP_OK) return e;
    const size_t alloc = n ? n : 1;
    uint8_t *a = heap_caps_malloc(alloc, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    uint8_t *b = verify ? heap_caps_malloc(alloc, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) : NULL;
    if (!a || (verify && !b)) {
        e = ESP_ERR_NO_MEM;
        goto out;
    }
    size_t na = n;
    e = str ? nvs_get_str(s, k, (char *)a, &na) : nvs_get_blob(s, k, a, &na);
    if (e != ESP_OK) goto out;
    if (!verify) {
        e = str ? nvs_set_str(d, k, (const char *)a) : nvs_set_blob(d, k, a, na);
        goto out;
    }
    size_t nb = 0;
    e = str ? nvs_get_str(d, k, NULL, &nb) : nvs_get_blob(d, k, NULL, &nb);
    if (e != ESP_OK) goto out;
    if (nb != na) {
        e = ESP_ERR_INVALID_SIZE;
        goto out;
    }
    e = str ? nvs_get_str(d, k, (char *)b, &nb) : nvs_get_blob(d, k, b, &nb);
    if (e == ESP_OK && memcmp(a, b, na) != 0) e = ESP_ERR_INVALID_CRC;
out:
    if (a) { mbedtls_platform_zeroize(a, alloc); heap_caps_free(a); }
    if (b) { mbedtls_platform_zeroize(b, alloc); heap_caps_free(b); }
    return e;
}

#define INT_OP(T, CT, GETF, SETF)                                   \
    case T: {                                                       \
        CT va = 0, vb = 0;                                          \
        e = GETF(s, k, &va);                                        \
        if (e != ESP_OK) break;                                     \
        if (verify) {                                               \
            e = GETF(d, k, &vb);                                    \
            if (e == ESP_OK && va != vb) e = ESP_ERR_INVALID_CRC;   \
        } else {                                                    \
            e = SETF(d, k, va);                                     \
        }                                                           \
        break;                                                      \
    }

static esp_err_t entry_op(const char *src, const char *dst, const nvs_entry_info_t *info, bool verify)
{
    nvs_handle_t s = 0, d = 0;
    esp_err_t e = nvs_open_from_partition(src, info->namespace_name, NVS_READONLY, &s);
    if (e != ESP_OK) return e;
    e = nvs_open_from_partition(dst, info->namespace_name, verify ? NVS_READONLY : NVS_READWRITE, &d);
    if (e != ESP_OK) {
        nvs_close(s);
        return e;
    }
    const char *k = info->key;
    switch (info->type) {
    INT_OP(NVS_TYPE_U8, uint8_t, nvs_get_u8, nvs_set_u8)
    INT_OP(NVS_TYPE_I8, int8_t, nvs_get_i8, nvs_set_i8)
    INT_OP(NVS_TYPE_U16, uint16_t, nvs_get_u16, nvs_set_u16)
    INT_OP(NVS_TYPE_I16, int16_t, nvs_get_i16, nvs_set_i16)
    INT_OP(NVS_TYPE_U32, uint32_t, nvs_get_u32, nvs_set_u32)
    INT_OP(NVS_TYPE_I32, int32_t, nvs_get_i32, nvs_set_i32)
    INT_OP(NVS_TYPE_U64, uint64_t, nvs_get_u64, nvs_set_u64)
    INT_OP(NVS_TYPE_I64, int64_t, nvs_get_i64, nvs_set_i64)
    case NVS_TYPE_STR:
        e = var_op(s, d, k, true, verify);
        break;
    case NVS_TYPE_BLOB:
        e = var_op(s, d, k, false, verify);
        break;
    default:
        e = ESP_ERR_NOT_SUPPORTED;
        break;
    }
    if (e == ESP_OK && !verify) e = nvs_commit(d);
    nvs_close(d);
    nvs_close(s);
    return e;
}

/* One pass over every entry of src: copy into dst, or verify against dst. */
static esp_err_t run_pass(const char *src, const char *dst, bool skip_legacy, bool verify,
                          int *count, int *skipped)
{
    *count = 0;
    if (skipped) *skipped = 0;
    nvs_iterator_t it = NULL;
    esp_err_t e = nvs_entry_find(src, NULL, NVS_TYPE_ANY, &it);
    if (e == ESP_ERR_NVS_NOT_FOUND) return ESP_OK; /* empty partition */
    if (e != ESP_OK) return e;
    esp_err_t res = ESP_OK;
    while (e == ESP_OK) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        if (skip_legacy && is_legacy_totp(info.namespace_name, info.key)) {
            if (skipped) (*skipped)++;
        } else {
            esp_err_t r = entry_op(src, dst, &info, verify);
            if (r != ESP_OK) {
                ESP_LOGE(TAG, "%s %s: entry %d failed (%s, type 0x%02x)", verify ? "verify" : "copy",
                         src, *count, esp_err_to_name(r), (unsigned)info.type);
                res = r;
                break;
            }
            (*count)++;
        }
        e = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    if (res == ESP_OK && e != ESP_ERR_NVS_NOT_FOUND) res = e;
    return res;
}

static bool key_present(const char *part, const char *ns, const char *key)
{
    nvs_handle_t h;
    if (nvs_open_from_partition(part, ns, NVS_READONLY, &h) != ESP_OK) return false;
    nvs_type_t t;
    const bool ok = nvs_find_key(h, key, &t) == ESP_OK;
    nvs_close(h);
    return ok;
}

static bool str_present(const char *part, const char *ns, const char *key)
{
    nvs_handle_t h;
    if (nvs_open_from_partition(part, ns, NVS_READONLY, &h) != ESP_OK) return false;
    size_t n = 0;
    const bool ok = nvs_get_str(h, key, NULL, &n) == ESP_OK && n > 1;
    nvs_close(h);
    return ok;
}

static int count_prefix(const char *part, const char *ns, const char *prefix)
{
    int n = 0;
    nvs_iterator_t it = NULL;
    esp_err_t e = nvs_entry_find(part, ns, NVS_TYPE_ANY, &it);
    while (e == ESP_OK) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        if (strncmp(info.key, prefix, strlen(prefix)) == 0) n++;
        e = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    return n;
}

/* Number of used TOTP/HOTP slots in the 70-slot store of a partition, -1 if absent. */
static int otp_used(const char *part)
{
    nvs_handle_t h;
    if (nvs_open_from_partition(part, "totp", NVS_READONLY, &h) != ESP_OK) return -1;
    const size_t cap = sizeof(totp_account_t) * TOTP_MAX_ACCOUNTS;
    totp_account_t *acc = heap_caps_calloc(1, cap, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    int used = -1;
    if (acc) {
        size_t n = cap;
        if (nvs_get_blob(h, "acc70", acc, &n) == ESP_OK) {
            used = 0;
            for (size_t i = 0; i < n / sizeof(totp_account_t); i++)
                if (acc[i].used) used++;
        }
        mbedtls_platform_zeroize(acc, cap);
        heap_caps_free(acc);
    }
    nvs_close(h);
    return used;
}

static void log_state(const char *when, const char *np, const char *op)
{
    ESP_LOGW(TAG, "state %s: fido_root=%d pin_state=%d admin_hash=%d wifi_sta=%d wifi_ap=%d "
                  "ble_bonds=%d otp_accounts=%d",
             when,
             (int)key_present(np, "fido_lab", "root_enc_v1"),
             (int)key_present(np, "fido_lab", "pin_retries"),
             (int)key_present(np, "admin", "phash"),
             (int)str_present(np, "netcfg", "sta_ssid"),
             (int)str_present(np, "netcfg", "ap_ssid"),
             count_prefix(np, "nimble_bond", "peer_sec"),
             otp_used(op));
}

esp_err_t nvs_stagea_init(void)
{
    /* Layout guard: never treat the old plaintext partition as encrypted. If this app
     * ever boots with the old partition table, stop before touching NVS or eFuses. */
    const esp_partition_t *pn = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                         ESP_PARTITION_SUBTYPE_DATA_NVS, PART_NVS);
    const esp_partition_t *po = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                         ESP_PARTITION_SUBTYPE_DATA_NVS, PART_OTP);
    if (!pn || pn->address != 0x880000 || !po || po->address != 0x890000) {
        ESP_LOGE(TAG, "unexpected partition layout (nvs/otpstore not at 0x880000/0x890000); "
                      "NVS and eFuses left untouched");
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t e = init_encrypted();
    if (e != ESP_OK) return e;

    nvs_handle_t h;
    uint8_t done = 0;
    if (nvs_open_from_partition(PART_NVS, MIG_NS, NVS_READONLY, &h) == ESP_OK) {
        (void)nvs_get_u8(h, MIG_DONE, &done);
        nvs_close(h);
    }
    if (done == 1) {
        ESP_LOGI(TAG, "migration already done; plaintext partitions not opened");
        log_state("encrypted", PART_NVS, PART_OTP);
        return ESP_OK;
    }

    if (!esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, PART_NVS_OLD) ||
        !esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, PART_OTP_OLD)) {
        ESP_LOGE(TAG, "partition table has no nvs_old/otp_old; migration not possible");
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGW(TAG, "one-time migration: plaintext nvs_old/otp_old -> encrypted nvs/otpstore");
    e = nvs_flash_init_partition(PART_NVS_OLD);
    if (e == ESP_OK) e = nvs_flash_init_partition(PART_OTP_OLD);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "plaintext partition init failed (%s); nothing copied", esp_err_to_name(e));
        return e;
    }
    log_state("plaintext before", PART_NVS_OLD, PART_OTP_OLD);

    const int otp_before = otp_used(PART_OTP_OLD);
    uint8_t os_mig = 0;
    if (nvs_open_from_partition(PART_OTP_OLD, "totp", NVS_READONLY, &h) == ESP_OK) {
        (void)nvs_get_u8(h, "mig", &os_mig);
        nvs_close(h);
    }
    /* Drop the legacy TOTP keys only when the 70-slot store already holds the accounts. */
    const bool skip_legacy = (os_mig == 1 && otp_before >= 0);

    int n_nvs = 0, n_skip = 0, n_otp = 0, v_nvs = 0, v_otp = 0;
    e = run_pass(PART_NVS_OLD, PART_NVS, skip_legacy, false, &n_nvs, &n_skip);
    if (e == ESP_OK) e = run_pass(PART_OTP_OLD, PART_OTP, false, false, &n_otp, NULL);
    if (e == ESP_OK) e = run_pass(PART_NVS_OLD, PART_NVS, skip_legacy, true, &v_nvs, NULL);
    if (e == ESP_OK) e = run_pass(PART_OTP_OLD, PART_OTP, false, true, &v_otp, NULL);
    const int otp_after = otp_used(PART_OTP);
    ESP_LOGW(TAG, "copied nvs=%d otp=%d (legacy TOTP keys skipped=%d); verified nvs=%d otp=%d; "
                  "otp accounts before=%d after=%d",
             n_nvs, n_otp, n_skip, v_nvs, v_otp, otp_before, otp_after);
    if (e != ESP_OK || v_nvs != n_nvs || v_otp != n_otp || otp_after != otp_before) {
        ESP_LOGE(TAG, "migration NOT complete (%s); marker not set, plaintext data untouched",
                 esp_err_to_name(e));
        return e != ESP_OK ? e : ESP_ERR_INVALID_STATE;
    }

    e = nvs_open_from_partition(PART_NVS, MIG_NS, NVS_READWRITE, &h);
    if (e == ESP_OK) {
        e = nvs_set_u16(h, MIG_N_NVS, (uint16_t)n_nvs);
        if (e == ESP_OK) e = nvs_set_u16(h, MIG_N_OTP, (uint16_t)n_otp);
        if (e == ESP_OK) e = nvs_set_u8(h, MIG_DONE, 1);
        if (e == ESP_OK) e = nvs_commit(h);
        done = 0;
        if (e == ESP_OK) e = nvs_get_u8(h, MIG_DONE, &done);
        nvs_close(h);
    }
    if (e != ESP_OK || done != 1) {
        ESP_LOGE(TAG, "marker write failed (%s); copy repeats next boot", esp_err_to_name(e));
        return e != ESP_OK ? e : ESP_ERR_INVALID_STATE;
    }
    (void)nvs_flash_deinit_partition(PART_NVS_OLD);
    (void)nvs_flash_deinit_partition(PART_OTP_OLD);
    ESP_LOGW(TAG, "migration done, marker set; plaintext partitions kept for a later cleanup");
    log_state("encrypted after", PART_NVS, PART_OTP);
    return ESP_OK;
}
