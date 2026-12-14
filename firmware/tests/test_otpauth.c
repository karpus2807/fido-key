#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "otpauth.h"

int main(void) {
    otpauth_t a;
    char err[64];
    assert(otpauth_parse(
        "otpauth://totp/Example:alice@e.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30",
        &a, err, sizeof(err)));
    assert(a.kind == 0 && a.digits == 6 && a.period == 30);
    assert(strcmp(a.name, "Example") == 0);
    assert(strcmp(a.secret, "JBSWY3DPEHPK3PXP") == 0);
    memset(a.secret, 0, sizeof(a.secret));

    assert(otpauth_parse("otpauth://hotp/Acme:bob?secret=JBSWY3DPEHPK3PXP&counter=3",
                         &a, err, sizeof(err)));
    assert(a.kind == 1 && a.counter == 3);
    memset(a.secret, 0, sizeof(a.secret));

    assert(!otpauth_parse("https://example.com", &a, err, sizeof(err)));
    assert(strstr(err, "otpauth") != NULL);
    assert(!otpauth_parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
                          &a, err, sizeof(err)));
    assert(strstr(err, "SHA1") != NULL);
    assert(!otpauth_parse("otpauth://totp/x?issuer=Z", &a, err, sizeof(err)));
    puts("PASS: otpauth parser");
    return 0;
}
