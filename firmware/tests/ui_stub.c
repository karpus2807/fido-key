#include "ui.h"
bool ui_start(void) { return false; }
bool ui_ready(void) { return false; }
void ui_set_usb(bool m) { (void)m; }
void ui_show_idle(void) {}
void ui_show_touch(ui_screen_t kind) { (void)kind; }
void ui_show_ok(const char *m) { (void)m; }
void ui_show_err(uint8_t c) { (void)c; }
void ui_show_wink(void) {}
void ui_show_totp(int i) { (void)i; }
bool ui_is_totp(void) { return false; }
int ui_totp_index(void) { return 0; }
void ui_totp_next(void) {}
void ui_hotp_advance_current(void) {}
void ui_tick(uint32_t n) { (void)n; }
