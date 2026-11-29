#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    UI_IDLE = 0,
    UI_TOUCH_REGISTER,
    UI_TOUCH_ASSERT,
    UI_TOUCH_GENERIC,
    UI_OK,
    UI_ERR,
    UI_WINK,
    UI_TOTP,
} ui_screen_t;

bool ui_start(void);
bool ui_ready(void);

void ui_set_usb(bool mounted);
void ui_show_idle(void);
void ui_show_touch(ui_screen_t kind);
void ui_show_ok(const char *msg);
void ui_show_err(uint8_t ctap_status);
void ui_show_wink(void);

/* OTP mode: long-press from idle. Short press cycles; HOTP medium = advance. */
void ui_show_totp(int account_index);
bool ui_is_totp(void);
int ui_totp_index(void);
void ui_totp_next(void);
void ui_hotp_advance_current(void);

void ui_tick(uint32_t now_ms);

#ifdef __cplusplus
}
#endif
