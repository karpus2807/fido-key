#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* USB HID keyboard instance used for TOTP/HOTP auto-type (composite with FIDO). */
#define OTP_KBD_HID_INST 1

esp_err_t otp_kbd_init(void);

/* Type UTF-8 decimal digits then optional Enter. Returns false if USB not ready.
 * Blocks the caller; prefer otp_kbd_request() from httpd or the FIDO loop. */
bool otp_kbd_type_digits(const char *digits6, bool press_enter);

/* Queue auto-type for account idx (non-blocking). Rate-limited. Does not log the code. */
bool otp_kbd_request(int idx);

bool otp_kbd_enter_enabled(void);
esp_err_t otp_kbd_set_enter(bool enabled);

#ifdef __cplusplus
}
#endif
