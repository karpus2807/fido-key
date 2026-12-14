#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OTPAUTH_NAME_MAX 16
#define OTPAUTH_ISSUER_MAX 40
#define OTPAUTH_ACCOUNT_MAX 48
#define OTPAUTH_SECRET_MAX 65

typedef struct {
    char name[OTPAUTH_NAME_MAX];
    char issuer[OTPAUTH_ISSUER_MAX];
    char account[OTPAUTH_ACCOUNT_MAX];
    char secret[OTPAUTH_SECRET_MAX];
    uint8_t kind;     /* 0 = TOTP, 1 = HOTP */
    uint8_t digits;
    uint16_t period;
    uint64_t counter;
} otpauth_t;

/* Parse an otpauth:// URI. On failure, writes a short reason to err (never the secret). */
bool otpauth_parse(const char *uri, otpauth_t *out, char *err, size_t err_len);

#ifdef __cplusplus
}
#endif
