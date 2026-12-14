#include "otpauth.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '%' && hexval(r[1]) >= 0 && hexval(r[2]) >= 0) {
            *w++ = (char)((hexval(r[1]) << 4) | hexval(r[2]));
            r += 3;
        } else if (*r == '+') {
            *w++ = ' ';
            r++;
        } else {
            *w++ = *r++;
        }
    }
    *w = 0;
}

static void fail(char *err, size_t n, const char *msg) {
    if (err && n) {
        strncpy(err, msg, n - 1);
        err[n - 1] = 0;
    }
}

static const char *query_val(const char *query, const char *key, char *out, size_t out_len) {
    if (!query || !key || !out || out_len == 0) return NULL;
    out[0] = 0;
    size_t klen = strlen(key);
    const char *p = query;
    while (p && *p) {
        if ((p == query || p[-1] == '&') && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            size_t i = 0;
            while (p[i] && p[i] != '&' && i + 1 < out_len) {
                out[i] = p[i];
                i++;
            }
            out[i] = 0;
            if (p[i] && p[i] != '&') return NULL; /* value longer than buffer: reject, do not truncate */
            url_decode(out);
            return out;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return NULL;
}

static void make_name(const char *label, const char *issuer, char *out, size_t n) {
    char buf[64];
    buf[0] = 0;
    if (issuer && issuer[0]) {
        strncpy(buf, issuer, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = 0;
    } else if (label && label[0]) {
        const char *colon = strchr(label, ':');
        if (colon && colon[1]) strncpy(buf, colon + 1, sizeof(buf) - 1);
        else strncpy(buf, label, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = 0;
    }
    /* Trim leading/trailing space */
    char *s = buf;
    while (*s == ' ') s++;
    size_t len = strlen(s);
    while (len && s[len - 1] == ' ') s[--len] = 0;
    if (!s[0]) strncpy(s, "Account", sizeof(buf) - (size_t)(s - buf) - 1);
    strncpy(out, s, n - 1);
    out[n - 1] = 0;
}

bool otpauth_parse(const char *uri, otpauth_t *out, char *err, size_t err_len) {
    if (err && err_len) err[0] = 0;
    if (!uri || !out) {
        fail(err, err_len, "invalid QR");
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->digits = 6;
    out->period = 30;
    out->kind = 0;

    const char *p = uri;
    if (strncmp(p, "OTPAuth://", 10) == 0 || strncmp(p, "otpauth://", 10) == 0) p += 10;
    else {
        fail(err, err_len, "not an otpauth QR");
        return false;
    }

    const char *slash = strchr(p, '/');
    if (!slash || slash == p) {
        fail(err, err_len, "missing account type");
        return false;
    }
    char typ[8];
    size_t typ_len = (size_t)(slash - p);
    if (typ_len >= sizeof(typ)) typ_len = sizeof(typ) - 1;
    memcpy(typ, p, typ_len);
    typ[typ_len] = 0;
    for (char *c = typ; *c; c++) *c = (char)tolower((unsigned char)*c);
    if (strcmp(typ, "totp") == 0) out->kind = 0;
    else if (strcmp(typ, "hotp") == 0) out->kind = 1;
    else {
        fail(err, err_len, "unsupported otpauth type");
        return false;
    }

    const char *label_start = slash + 1;
    const char *q = strchr(label_start, '?');
    char label[80];
    label[0] = 0;
    if (q) {
        size_t n = (size_t)(q - label_start);
        if (n >= sizeof(label)) n = sizeof(label) - 1;
        memcpy(label, label_start, n);
        label[n] = 0;
        q++;
    } else {
        strncpy(label, label_start, sizeof(label) - 1);
        label[sizeof(label) - 1] = 0;
        q = "";
    }
    url_decode(label);

    char secret[OTPAUTH_SECRET_MAX];
    char issuer[40];
    char algo[16];
    char digits[8];
    char period[8];
    char counter[24];
    secret[0] = issuer[0] = algo[0] = digits[0] = period[0] = counter[0] = 0;
    query_val(q, "secret", secret, sizeof(secret));
    query_val(q, "issuer", issuer, sizeof(issuer));
    query_val(q, "algorithm", algo, sizeof(algo));
    query_val(q, "digits", digits, sizeof(digits));
    query_val(q, "period", period, sizeof(period));
    query_val(q, "counter", counter, sizeof(counter));

    if (!secret[0]) {
        fail(err, err_len, "QR has no secret");
        return false;
    }
    /* Strip spaces and padding from the secret; never log it. */
    char *w = secret;
    for (char *r = secret; *r; r++) {
        if (*r == '=' || isspace((unsigned char)*r)) continue;
        *w++ = *r;
    }
    *w = 0;
    if (strlen(secret) < 16 || strlen(secret) >= OTPAUTH_SECRET_MAX) {
        fail(err, err_len, "QR secret length is invalid");
        memset(secret, 0, sizeof(secret));
        return false;
    }

    if (algo[0]) {
        for (char *c = algo; *c; c++) *c = (char)tolower((unsigned char)*c);
        if (strcmp(algo, "sha1") != 0) {
            fail(err, err_len, "only SHA1 accounts are supported");
            memset(secret, 0, sizeof(secret));
            return false;
        }
    }
    if (digits[0]) {
        int d = atoi(digits);
        if (d != 6) {
            fail(err, err_len, "only 6-digit codes are supported");
            memset(secret, 0, sizeof(secret));
            return false;
        }
    }
    if (period[0]) {
        int per = atoi(period);
        if (out->kind == 0 && per != 30) {
            fail(err, err_len, "only 30-second TOTP is supported");
            memset(secret, 0, sizeof(secret));
            return false;
        }
    }
    if (out->kind == 1 && counter[0]) out->counter = (uint64_t)strtoull(counter, NULL, 10);

    /* Account is the label after "issuer:", or the whole label. */
    const char *acct = label;
    const char *colon = strchr(label, ':');
    if (colon && colon[1]) {
        if (!issuer[0]) {
            size_t n = (size_t)(colon - label);
            if (n >= sizeof(issuer)) n = sizeof(issuer) - 1;
            memcpy(issuer, label, n);
            issuer[n] = 0;
        }
        acct = colon + 1;
    }
    strncpy(out->issuer, issuer, sizeof(out->issuer) - 1);
    strncpy(out->account, acct, sizeof(out->account) - 1);
    make_name(label, issuer, out->name, sizeof(out->name));
    if (!out->account[0] && out->name[0])
        strncpy(out->account, out->name, sizeof(out->account) - 1);
    out->digits = 6;
    out->period = (out->kind == 1) ? 0 : 30;
    strncpy(out->secret, secret, sizeof(out->secret) - 1);
    out->secret[sizeof(out->secret) - 1] = 0;
    memset(secret, 0, sizeof(secret));
    return true;
}
