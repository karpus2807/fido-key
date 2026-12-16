#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TOTP_MAX_ACCOUNTS 70  /* SUR-65: otpstore partition (legacy NVS store held 30) */
#define TOTP_NAME_LEN     16
#define TOTP_ISSUER_LEN   40
#define TOTP_ACCOUNT_LEN  48
#define TOTP_SECRET_MAX   64
#define TOTP_PERIOD_SEC   30
#define TOTP_DIGITS       6

typedef enum {
    OTP_KIND_TOTP = 0,
    OTP_KIND_HOTP = 1,
} otp_kind_t;

typedef struct {
    char name[TOTP_NAME_LEN];
    uint8_t secret[TOTP_SECRET_MAX];
    uint8_t secret_len;
    uint8_t kind;       /* otp_kind_t */
    uint8_t _pad;
    uint64_t counter;   /* HOTP moving factor */
    bool used;
} totp_account_t;

/* Sidecar labels (separate NVS key). Never stored in the acc30 secret blob. */
typedef struct {
    char issuer[TOTP_ISSUER_LEN];
    char account[TOTP_ACCOUNT_LEN];
    uint8_t digits;   /* 6 */
    uint8_t algo;     /* 0 = SHA1 */
    uint16_t period;  /* 30 */
} totp_label_t;

esp_err_t totp_store_init(void);
/* Usable slots right now: 70 on otpstore, 30 if it fell back to the legacy store. */
int totp_store_max(void);
int totp_store_count(void);
bool totp_store_get(int idx, totp_account_t *out);
esp_err_t totp_store_add(const char *name, const char *base32_secret); /* TOTP */
esp_err_t hotp_store_add(const char *name, const char *base32_secret, uint64_t start_counter);
esp_err_t totp_store_add_ex(const char *name, const char *base32_secret,
                            const char *issuer, const char *account,
                            otp_kind_t kind, uint8_t digits, uint16_t period,
                            uint64_t start_counter);
bool totp_store_get_label(int idx, totp_label_t *out);
/* Update issuer/account only. Never reads or changes the secret. */
esp_err_t totp_store_set_label(int idx, const char *issuer, const char *account);
/* Bumped when labels or the account set change; used to refresh the display. */
uint32_t totp_store_label_rev(void);
/* Log per-account name/issuer/account LENGTHS and first/last chars only. Never secrets or codes. */
void totp_store_log_labels(void);
/* heading is "issuer · account", or the short name, never a secret. */
void totp_format_heading(const totp_account_t *acc, const totp_label_t *lbl,
                         char *out, size_t out_len);
esp_err_t totp_store_del(int idx);
esp_err_t totp_store_clear(void);
/* Factory reset only: take the store lock (bounded) and never release it, so no
 * OTP NVS write is in flight while NVS is erased. True if the lock was taken. */
bool totp_store_quiesce(uint32_t ms);

/* TOTP: time-based. HOTP: uses acc->counter (does not advance). */
int totp_code_now(const totp_account_t *acc, int64_t unix_sec);
int hotp_code(const totp_account_t *acc);
/* Advance HOTP counter and persist; returns new code or -1. */
int hotp_advance(int idx);
int totp_seconds_left(int64_t unix_sec);

bool totp_time_is_set(void);
/* Sets ESP clock; also writes DS3231 CMOS when present. */
esp_err_t totp_time_set_unix(int64_t unix_sec);
/* Sets ESP clock only (used when restoring FROM CMOS). */
esp_err_t totp_time_set_unix_from_rtc(int64_t unix_sec);
int64_t totp_time_unix(void);

#ifdef __cplusplus
}
#endif
