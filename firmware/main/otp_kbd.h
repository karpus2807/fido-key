#pragma once
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* USB HID keyboard instance used for TOTP/HOTP auto-type (composite with FIDO). */
#define OTP_KBD_HID_INST 1

/* Type UTF-8 decimal digits then optional Enter. Returns false if USB not ready. */
bool otp_kbd_type_digits(const char *digits6, bool press_enter);

#ifdef __cplusplus
}
#endif
