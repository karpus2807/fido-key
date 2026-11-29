#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TOTP_MAX_ACCOUNTS 25
#define TOTP_NAME_LEN     16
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

esp_err_t totp_store_init(void);
int totp_store_count(void);
bool totp_store_get(int idx, totp_account_t *out);
esp_err_t totp_store_add(const char *name, const char *base32_secret); /* TOTP */
esp_err_t hotp_store_add(const char *name, const char *base32_secret, uint64_t start_counter);
esp_err_t totp_store_del(int idx);
esp_err_t totp_store_clear(void);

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
