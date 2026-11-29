#include "ui.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "battery.h"
#include "ble_ctrl.h"
#include "esp_log.h"
#include "fido_crypto.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "net_mgr.h"
#include "ssd1306.h"
#include "totp.h"

static const char *TAG = "ui";

static ui_screen_t s_screen = UI_IDLE;
static bool s_usb;
static bool s_ready;
static uint32_t s_flash_until;
static uint32_t s_pulse_t;
static uint32_t s_totp_refresh;
static uint32_t s_home_refresh;
static char s_flash_msg[22];
static uint8_t s_err_code;
static int s_totp_idx;

/* ---- tiny icons (7–8 px) ---- */

static void icon_usb(int x, int y, bool on) {
    /* simplified USB plug */
    ssd1306_rect(x + 2, y, 3, 2, on, true);
    ssd1306_vline(x + 3, y + 2, 4, on);
    ssd1306_hline(x + 1, y + 5, 5, on);
    ssd1306_pixel(x, y + 6, on);
    ssd1306_pixel(x + 6, y + 6, on);
}

static void icon_wifi(int x, int y, int bars, bool on) {
    /* bars: 0=off dot, 1–3 arcs */
    ssd1306_pixel(x + 3, y + 6, on);
    if (bars >= 1) {
        ssd1306_pixel(x + 2, y + 4, on);
        ssd1306_pixel(x + 3, y + 4, on);
        ssd1306_pixel(x + 4, y + 4, on);
    }
    if (bars >= 2) {
        ssd1306_pixel(x + 1, y + 2, on);
        ssd1306_pixel(x + 2, y + 2, on);
        ssd1306_pixel(x + 4, y + 2, on);
        ssd1306_pixel(x + 5, y + 2, on);
    }
    if (bars >= 3) {
        ssd1306_hline(x, y, 7, on);
        ssd1306_pixel(x, y + 1, on);
        ssd1306_pixel(x + 6, y + 1, on);
    }
}

static void icon_bt(int x, int y, bool on) {
    /* Bluetooth rune */
    ssd1306_vline(x + 3, y, 7, on);
    ssd1306_pixel(x + 4, y + 1, on);
    ssd1306_pixel(x + 5, y + 2, on);
    ssd1306_pixel(x + 4, y + 3, on);
    ssd1306_pixel(x + 5, y + 4, on);
    ssd1306_pixel(x + 4, y + 5, on);
    ssd1306_pixel(x + 2, y + 1, on);
    ssd1306_pixel(x + 1, y + 2, on);
    ssd1306_pixel(x + 2, y + 3, on);
    ssd1306_pixel(x + 1, y + 4, on);
    ssd1306_pixel(x + 2, y + 5, on);
}

static void icon_lock(int x, int y, bool locked) {
    if (locked) {
        ssd1306_rect(x + 1, y + 3, 5, 4, true, true);
        ssd1306_pixel(x + 2, y + 1, true);
        ssd1306_pixel(x + 3, y, true);
        ssd1306_pixel(x + 4, y + 1, true);
        ssd1306_pixel(x + 2, y + 2, true);
        ssd1306_pixel(x + 4, y + 2, true);
        ssd1306_pixel(x + 3, y + 4, false); /* keyhole */
    } else {
        ssd1306_rect(x + 1, y + 3, 5, 4, true, false);
        ssd1306_pixel(x + 2, y + 1, true);
        ssd1306_pixel(x + 3, y, true);
        ssd1306_pixel(x + 4, y, true);
        ssd1306_pixel(x + 5, y + 1, true);
    }
}

/* Battery outline + fill level; optional charge bolt */
static void icon_battery(int x, int y, int pct, bat_state_t st, bool on) {
    ssd1306_rect(x, y + 1, 11, 6, on, false);
    ssd1306_pixel(x + 11, y + 3, on);
    ssd1306_pixel(x + 11, y + 4, on);
    int fill = 0;
    if (pct >= 0) {
        fill = (pct * 7) / 100;
        if (pct > 0 && fill < 1) fill = 1;
        if (fill > 7) fill = 7;
    }
    for (int i = 0; i < fill; i++) ssd1306_vline(x + 2 + i, y + 3, 2, on);
    if (st == BAT_CHARGING) {
        ssd1306_pixel(x + 5, y + 2, on);
        ssd1306_pixel(x + 6, y + 3, on);
        ssd1306_pixel(x + 4, y + 4, on);
        ssd1306_pixel(x + 5, y + 5, on);
    }
}

static void draw_key_icon(int cx, int cy, int scale) {
    int r = 3 * scale;
    for (int dy = -r; dy <= r; dy++) {
        for (int dx = -r; dx <= r; dx++) {
            if (dx * dx + dy * dy <= r * r) ssd1306_pixel(cx + dx, cy + dy, true);
        }
    }
    for (int i = 0; i < 5 * scale; i++) ssd1306_pixel(cx + r + i, cy, true);
    ssd1306_pixel(cx + r + 3 * scale, cy + scale, true);
    ssd1306_pixel(cx + r + 5 * scale, cy + scale, true);
}

static void draw_digit_2x(int x, int y, char c) {
    ssd1306_char(x, y, c, true);
    ssd1306_char(x + 1, y, c, true);
    ssd1306_char(x, y + 1, c, true);
    ssd1306_char(x + 1, y + 1, c, true);
}

static void draw_code_big(const char *six) {
    int x = 10;
    int y = 22;
    for (int i = 0; i < 6 && six[i]; i++) {
        if (i == 3) x += 4; /* gap mid */
        draw_digit_2x(x, y, six[i]);
        x += 16;
    }
}

static void draw_status_bar(void) {
    /* Brand left · status icons right */
    ssd1306_text(0, 1, "FIDOKEY", true);

    net_status_t net;
    ble_status_t ble;
    bat_status_t bat;
    net_mgr_get_status(&net);
    ble_ctrl_get_status(&ble);
    battery_get(&bat);

    int wifi_bars = 0;
    if (net.sta_got_ip) wifi_bars = 3;
    else if (net.ap_up) wifi_bars = 2;
    else if (net.sta_up) wifi_bars = 1;

    int ix = 62;
    icon_usb(ix, 1, s_usb);
    ix += 10;
    icon_wifi(ix, 1, wifi_bars, true);
    ix += 10;
    icon_bt(ix, 1, ble.enabled);
    ix += 10;
    icon_lock(ix, 1, fc_is_configured());
    ix += 11;
    icon_battery(ix, 1, bat.percent, bat.state, true);

    ssd1306_hline(0, 11, 128, true);
}

static void trunc_copy(char *dst, size_t dst_len, const char *src, size_t max_chars) {
    if (!dst_len) return;
    size_t n = 0;
    if (src) {
        while (src[n] && n < max_chars && n + 1 < dst_len) {
            dst[n] = src[n];
            n++;
        }
    }
    dst[n] = 0;
}

static const char *bat_label(bat_state_t st) {
    switch (st) {
    case BAT_CHARGING: return "Charging";
    case BAT_FULL: return "Full";
    case BAT_DISCHARGING: return "Battery";
    default: return "Ready";
    }
}

static void draw_bat_bar(int x, int y, int w, int h, int pct) {
    ssd1306_rect(x, y, w, h, true, false);
    if (pct < 0) return;
    int fill = (pct * (w - 2)) / 100;
    if (pct > 0 && fill < 1) fill = 1;
    if (fill > w - 2) fill = w - 2;
    if (fill > 0) ssd1306_rect(x + 1, y + 1, fill, h - 2, true, true);
}

static void draw_home(void) {
    ssd1306_clear();
    draw_status_bar();

    net_status_t net;
    bat_status_t bat;
    net_mgr_get_status(&net);
    battery_get(&bat);

    char line[28];
    char short_ssid[14];

    /* Clock hero */
    if (totp_time_is_set()) {
        time_t t = (time_t)totp_time_unix();
        struct tm tm;
        localtime_r(&t, &tm);
        int h24 = tm.tm_hour;
        const char *ap = (h24 >= 12) ? "PM" : "AM";
        int h12 = h24 % 12;
        if (h12 == 0) h12 = 12;
        snprintf(line, sizeof(line), "%d:%02d %s", h12, tm.tm_min, ap);
    } else {
        snprintf(line, sizeof(line), "--:--");
    }
    ssd1306_text_centered(15, line, true);

    /* Battery */
    if (bat.percent >= 0) {
        draw_bat_bar(4, 27, 56, 6, bat.percent);
        snprintf(line, sizeof(line), "%d%% %s", bat.percent, bat_label(bat.state));
        ssd1306_text(64, 26, line, true);
    } else {
        ssd1306_text_centered(26, "No battery", true);
    }

    ssd1306_hline(0, 36, 128, true);

    /* Wi-Fi / AP + FIDO PIN */
    if (net.sta_got_ip) {
        trunc_copy(short_ssid, sizeof(short_ssid), net.sta_ssid, 11);
        snprintf(line, sizeof(line), "%s", short_ssid[0] ? short_ssid : "Wi-Fi");
    } else if (net.ap_up) {
        trunc_copy(short_ssid, sizeof(short_ssid), net.ap_ssid, 11);
        snprintf(line, sizeof(line), "AP %s", short_ssid[0] ? short_ssid : "on");
    } else {
        snprintf(line, sizeof(line), "Wi-Fi off");
    }
    ssd1306_text(2, 39, line, true);
    ssd1306_text(98, 39, fc_is_configured() ? "PIN ok" : "no PIN", true);

    if (net.sta_got_ip && net.sta_ip[0])
        trunc_copy(line, sizeof(line), net.sta_ip, 15);
    else if (net.ap_up)
        trunc_copy(line, sizeof(line), net.ap_ip[0] ? net.ap_ip : "192.168.4.1", 15);
    else
        snprintf(line, sizeof(line), "%s", s_usb ? "USB FIDO ready" : "Plug USB OTG");
    ssd1306_text(2, 48, line, true);

    /* Footer hint */
    ssd1306_rect(0, 56, 128, 8, true, true);
    int n_otp = totp_store_count();
    if (n_otp > 0)
        snprintf(line, sizeof(line), "hold=OTP mid=type (%d)", n_otp > 9 ? 9 : n_otp);
    else
        snprintf(line, sizeof(line), "hold=OTP  add in Web");
    int tw = (int)strlen(line) * 6;
    int tx = (128 - tw) / 2;
    if (tx < 1) tx = 1;
    ssd1306_text(tx, 57, line, false);

    ssd1306_show();
}

static void draw_touch(ui_screen_t kind, bool invert_box) {
    ssd1306_clear();
    draw_status_bar();

    const char *title = "Confirm";
    const char *sub = "Press touch pad";
    if (kind == UI_TOUCH_REGISTER) {
        title = "Register key";
        sub = "Touch to create";
    } else if (kind == UI_TOUCH_ASSERT) {
        title = "Sign in";
        sub = "Touch to approve";
    }

    ssd1306_text_centered(16, title, true);
    /* Pulsing action box */
    ssd1306_rect(18, 28, 92, 18, true, invert_box);
    if (!invert_box) ssd1306_rect(20, 30, 88, 14, true, false);
    ssd1306_text_centered(33, "TOUCH", !invert_box);
    ssd1306_text_centered(52, sub, true);
    ssd1306_show();
}

static void draw_flash(bool ok) {
    ssd1306_clear();
    draw_status_bar();
    ssd1306_rect(10, 20, 108, 34, true, false);
    if (ok) {
        ssd1306_text_centered(28, "OK", true);
    } else {
        ssd1306_text_centered(28, "ERROR", true);
    }
    if (s_flash_msg[0]) {
        ssd1306_text_centered(42, s_flash_msg, true);
    } else if (!ok) {
        char b[16];
        snprintf(b, sizeof(b), "0x%02X", s_err_code);
        ssd1306_text_centered(42, b, true);
    }
    ssd1306_show();
}

static void draw_totp(void) {
    ssd1306_clear();
    draw_status_bar();

    if (totp_store_count() == 0) {
        ssd1306_text_centered(22, "No OTP accounts", true);
        ssd1306_text_centered(36, "Add in Web admin", true);
        ssd1306_text_centered(50, "hold = exit", true);
        ssd1306_show();
        return;
    }

    totp_account_t acc;
    int found = -1;
    for (int k = 0; k < TOTP_MAX_ACCOUNTS; k++) {
        int i = (s_totp_idx + k) % TOTP_MAX_ACCOUNTS;
        if (totp_store_get(i, &acc)) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        ssd1306_text_centered(30, "No OTP", true);
        ssd1306_show();
        return;
    }
    s_totp_idx = found;

    bool is_hotp = (acc.kind == OTP_KIND_HOTP);
    if (!is_hotp && !totp_time_is_set()) {
        ssd1306_text_centered(22, "Need time", true);
        ssd1306_text_centered(36, "Connect WiFi", true);
        ssd1306_text_centered(48, "or set in Web", true);
        ssd1306_show();
        return;
    }

    int64_t now = totp_time_unix();
    int code = is_hotp ? hotp_code(&acc) : totp_code_now(&acc, now);
    unsigned c = (code < 0) ? 0u : (unsigned)(code % 1000000);
    char digits[16];
    snprintf(digits, sizeof(digits), "%06u", c);

    /* Kind badge + name */
    ssd1306_rect(2, 13, 30, 9, true, true);
    ssd1306_text(4, 14, is_hotp ? "HOTP" : "TOTP", false);
    char name[16];
    trunc_copy(name, sizeof(name), acc.name, 12);
    ssd1306_text(36, 14, name, true);

    draw_code_big(digits);

    if (is_hotp) {
        char sub[22];
        snprintf(sub, sizeof(sub), "c=%llu  mid=next", (unsigned long long)acc.counter);
        ssd1306_text_centered(52, sub, true);
    } else {
        int left = totp_seconds_left(now);
        int bar_w = (left * 108) / TOTP_PERIOD_SEC;
        if (bar_w < 2) bar_w = 2;
        ssd1306_rect(10, 52, 108, 7, true, false);
        ssd1306_rect(10, 52, bar_w, 7, true, true);
        char sec[12];
        if (left < 0) left = 0;
        if (left > 99) left = 99;
        snprintf(sec, sizeof(sec), "%ds", left);
        ssd1306_text(112 - (int)strlen(sec) * 6, 42, sec, true);
    }
    ssd1306_show();
}

static void boot_animation(void) {
    ssd1306_clear();
    ssd1306_text_centered(22, "FIDOKEY", true);
    ssd1306_text_centered(36, "lab security key", true);
    ssd1306_show();
    vTaskDelay(pdMS_TO_TICKS(280));

    for (int s = 1; s <= 3; s++) {
        ssd1306_clear();
        draw_key_icon(28, 28, s);
        ssd1306_text(52, 20, "FIDO2", true);
        ssd1306_text(52, 32, "OTP", true);
        ssd1306_text(52, 44, "Web UI", true);
        ssd1306_show();
        vTaskDelay(pdMS_TO_TICKS(80));
    }

    for (int w = 0; w <= 100; w += 10) {
        ssd1306_clear();
        ssd1306_text_centered(20, "Starting", true);
        ssd1306_rect(14, 38, 100, 10, true, false);
        if (w > 0) ssd1306_rect(14, 38, w, 10, true, true);
        ssd1306_text_centered(52, "LAB ONLY", true);
        ssd1306_show();
        vTaskDelay(pdMS_TO_TICKS(24));
    }
}

bool ui_start(void) {
    ssd1306_cfg_t cfg = {
        .sda_gpio = 21,
        .scl_gpio = 47,
        .addr = 0x3C,
        .clk_hz = 100000,
    };
    if (ssd1306_init(&cfg) != ESP_OK) {
        ESP_LOGW(TAG, "OLED missing — UI disabled");
        s_ready = false;
        return false;
    }
    s_ready = true;
    boot_animation();
    s_screen = UI_IDLE;
    draw_home();
    return true;
}

bool ui_ready(void) { return s_ready; }

void ui_set_usb(bool mounted) {
    if (s_usb == mounted) return;
    s_usb = mounted;
    if (s_ready && s_screen == UI_IDLE) draw_home();
}

void ui_show_idle(void) {
    if (!s_ready) return;
    s_screen = UI_IDLE;
    s_flash_until = 0;
    s_home_refresh = 0;
    draw_home();
}

void ui_show_touch(ui_screen_t kind) {
    if (!s_ready) return;
    if (kind != UI_TOUCH_REGISTER && kind != UI_TOUCH_ASSERT && kind != UI_TOUCH_GENERIC)
        kind = UI_TOUCH_GENERIC;
    s_screen = kind;
    s_pulse_t = 0;
    draw_touch(kind, false);
}

void ui_show_ok(const char *msg) {
    if (!s_ready) return;
    s_screen = UI_OK;
    s_flash_msg[0] = 0;
    if (msg) {
        strncpy(s_flash_msg, msg, sizeof(s_flash_msg) - 1);
        s_flash_msg[sizeof(s_flash_msg) - 1] = 0;
    }
    s_flash_until = 0;
    draw_flash(true);
}

void ui_show_err(uint8_t ctap_status) {
    if (!s_ready) return;
    s_screen = UI_ERR;
    s_err_code = ctap_status;
    s_flash_msg[0] = 0;
    s_flash_until = 0;
    draw_flash(false);
}

void ui_show_wink(void) {
    if (!s_ready) return;
    s_screen = UI_WINK;
    s_flash_until = 0;
    ssd1306_fill(true);
    ssd1306_show();
}

void ui_show_totp(int account_index) {
    if (!s_ready) return;
    s_screen = UI_TOTP;
    s_totp_idx = account_index;
    s_totp_refresh = 0;
    draw_totp();
}

bool ui_is_totp(void) { return s_screen == UI_TOTP; }
int ui_totp_index(void) { return s_totp_idx; }

void ui_totp_next(void) {
    if (s_screen != UI_TOTP) return;
    for (int k = 1; k <= TOTP_MAX_ACCOUNTS; k++) {
        int i = (s_totp_idx + k) % TOTP_MAX_ACCOUNTS;
        totp_account_t a;
        if (totp_store_get(i, &a)) {
            s_totp_idx = i;
            draw_totp();
            return;
        }
    }
}

void ui_hotp_advance_current(void) {
    if (s_screen != UI_TOTP) return;
    totp_account_t a;
    if (!totp_store_get(s_totp_idx, &a) || a.kind != OTP_KIND_HOTP) return;
    if (hotp_advance(s_totp_idx) >= 0) draw_totp();
}

void ui_tick(uint32_t now_ms) {
    if (!s_ready) return;

    if (s_screen == UI_OK || s_screen == UI_ERR || s_screen == UI_WINK) {
        uint32_t dur = (s_screen == UI_WINK) ? 280u : 1600u;
        if (s_flash_until == 0) s_flash_until = now_ms + dur;
        if ((int32_t)(now_ms - s_flash_until) >= 0) ui_show_idle();
        return;
    }

    if (s_screen == UI_TOUCH_REGISTER || s_screen == UI_TOUCH_ASSERT ||
        s_screen == UI_TOUCH_GENERIC) {
        if ((uint32_t)(now_ms - s_pulse_t) >= 400u) {
            s_pulse_t = now_ms;
            static bool inv;
            inv = !inv;
            draw_touch(s_screen, inv);
        }
        return;
    }

    if (s_screen == UI_TOTP) {
        if ((uint32_t)(now_ms - s_totp_refresh) >= 500u) {
            s_totp_refresh = now_ms;
            draw_totp();
        }
        return;
    }

    if (s_screen == UI_IDLE) {
        if ((uint32_t)(now_ms - s_home_refresh) >= 1000u) {
            s_home_refresh = now_ms;
            battery_poll();
            draw_home();
        }
    }
}
