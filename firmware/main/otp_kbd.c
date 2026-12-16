#include "otp_kbd.h"

#include <stdio.h>
#include <string.h>

#include "class/hid/hid_device.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "nvs.h"
#include "totp.h"
#include "tusb.h"
#include "uart_link.h"
#include "ble_hid.h"

static const char *TAG = "otp_kbd";
static const char *NVS_NS = "otp_kbd";
static const char *NVS_ENTER = "enter";

#define RATE_LIMIT_MS 1000
/* Only a code that is about to roll over (<= 1 s left) is worth waiting for;
 * otherwise type at once so a tap finishes in well under 2 s. */
#define EXPIRE_WAIT_SEC 1
/* The whole typing of one code (7 keys) must finish inside this budget; a
 * host that does not poll the keyboard endpoint gives an error, not a hang. */
#define TYPE_BUDGET_MS 1500
#define KBD_READY_WAIT_MS 250

/* Transport trace for the Android keyboard investigation: logs states, chosen
 * transport and per-key results (counts only, never key codes or characters)
 * with tag "kbdtrace", and shows the job result as an on-screen notice. */
/* SUR-65: FK_KBD_TRACE keeps the detailed on-screen result toast; the
 * "kbdtrace" log lines are only built with CONFIG_FIDOKEY_KBD_TRACE_LOG (off). */
#if defined(FK_KBD_TRACE) && defined(CONFIG_FIDOKEY_KBD_TRACE_LOG)
#define KT(...) ESP_LOGI("kbdtrace", __VA_ARGS__)
#else
#define KT(...) do { } while (0)
#endif

static QueueHandle_t s_q;
static bool s_enter = true;
static int64_t s_last_type_us;
static volatile int s_busy;
static int64_t s_deadline_us;
static bool over_budget(void) { return esp_timer_get_time() > s_deadline_us; }

static uint8_t hid_keycode_digit(char c) {
    if (c == '0') return HID_KEY_0;
    if (c >= '1' && c <= '9') return (uint8_t)(HID_KEY_1 + (c - '1'));
    return 0;
}

static bool kbd_ready(void) {
    return tud_mounted() && tud_hid_n_ready(OTP_KBD_HID_INST);
}

/* tud_mounted() stays true after the USB cable is pulled (the S3 has no VBUS
 * sensing, so it only sees the bus go idle = "suspended"). A host that is really
 * there is mounted AND not suspended. */
static bool usb_host_present(void) { return tud_mounted() && !tud_suspended(); }

/* USB and BLE keyboards are independent: neither one's state (connected,
 * subscribed, mounted, suspended) ever disables, mutes or deinitialises the
 * other. A job goes out on whichever is live right now (USB preferred). */
static bool any_kbd(void) { return usb_host_present() || ble_hid_kbd_ready(); }

static bool s_use_ble;   /* chosen once per code by choose_target(), may flip USB->BLE once */
static int s_usb_keys;   /* key-downs the USB host accepted in this job */
static int s_total_keys; /* keys in this job (trace only) */
static int s_key_no;
static int s_ok_keys;
static bool s_fell_back;

#ifdef FK_KBD_TRACE
static char s_toast[80];
static bool s_toast_err;
static const char *s_why = "";

/* Never logs key codes or characters, only counts and states. */
static void trace_state(const char *when) {
    bool ks = false, fs = false, sec = false;
    int nconn = 0;
    ble_hid_trace_state(&ks, &fs, &sec, &nconn);
    KT("%s: usb mounted=%d suspended=%d hid_ready=%d | ble conns=%d kbd_subscribed=%d fido_subscribed=%d secure=%d kbd_ready=%d",
       when, (int)tud_mounted(), (int)tud_suspended(), (int)tud_hid_n_ready(OTP_KBD_HID_INST),
       nconn, (int)ks, (int)fs, (int)sec, (int)ble_hid_kbd_ready());
}

static const char *ble_reason(void) {
    bool ks = false, fs = false, sec = false;
    int nconn = 0;
    ble_hid_trace_state(&ks, &fs, &sec, &nconn);
    if (ble_hid_kbd_ready()) return "BLE ready";
    if (nconn == 0) return "BLE not connected";
    if (!ks) return fs ? "BLE: host only took FIDO svc" : "BLE not subscribed";
    return "BLE link not secure";
}
#endif

static bool send_key_ble(uint8_t keycode) {
    uint8_t down[8] = {0, 0, keycode, 0, 0, 0, 0, 0};
    uint8_t up[8] = {0};
    bool okd = ble_hid_kbd_send(down);
    KT("key %d/%d BLE down %s rc=%d", s_key_no, s_total_keys, okd ? "ok" : "FAIL", ble_hid_trace_rc());
    if (!okd) return false;
    vTaskDelay(pdMS_TO_TICKS(30));
    bool ok = ble_hid_kbd_send(up);
    KT("key %d/%d BLE up %s rc=%d", s_key_no, s_total_keys, ok ? "ok" : "FAIL", ble_hid_trace_rc());
    vTaskDelay(pdMS_TO_TICKS(30));
    return ok;
}

/* USB preferred, but only when the host really polls the keyboard endpoint:
 * an empty (all keys up) report is queued as a probe and must complete quickly.
 * A cable that was pulled, a suspended bus or a host that ignores the keyboard
 * falls back to a subscribed BLE keyboard instead of failing. */
static bool choose_target(void) {
    s_use_ble = false;
    const bool ble = ble_hid_kbd_ready();
#ifdef FK_KBD_TRACE
    s_why = "";
#endif
    if (usb_host_present() && kbd_ready()) {
        uint8_t none[6] = {0};
        bool queued = tud_hid_n_keyboard_report(OTP_KBD_HID_INST, 0, 0, none);
        if (queued) {
            for (int i = 0; i < KBD_READY_WAIT_MS / 5; i++) {
                vTaskDelay(pdMS_TO_TICKS(5));
                if (kbd_ready()) {   /* the host took the report */
                    KT("probe=ok (waited %d ms)", (i + 1) * 5);
                    KT("transport=USB why: usb live%s", ble ? " (ble also live, usb preferred)" : "");
                    return true;
                }
            }
        }
        KT("probe=FAIL (queued=%d, no poll within %d ms)", (int)queued, KBD_READY_WAIT_MS);
#ifdef FK_KBD_TRACE
        s_why = "usb probe failed";
#endif
        ESP_LOGW(TAG, "USB keyboard endpoint not polled by host; trying BLE");
    } else {
#ifdef FK_KBD_TRACE
        s_why = !tud_mounted() ? "usb not mounted" : tud_suspended() ? "usb suspended" : "usb hid not ready";
#endif
        KT("probe=skipped (%s)", s_why);
    }
    if (ble) {
        s_use_ble = true;
        KT("transport=BLE why: %s, ble kbd live", s_why);
        return true;
    }
    KT("transport=NONE why: %s, %s", s_why, ble_reason());
    return false;
}

static bool send_key_usb(uint8_t keycode) {
    uint8_t empty[6] = {0};
    uint8_t keys[6] = {keycode, 0, 0, 0, 0, 0};
    if (tud_suspended()) {   /* bus went idle: do not wait, let the caller fall back */
        KT("key %d/%d USB suspended", s_key_no, s_total_keys);
        return false;
    }
    for (int i = 0; i < 80 && !kbd_ready() && !over_budget(); i++) vTaskDelay(pdMS_TO_TICKS(5));
    if (!kbd_ready() || over_budget()) {
        KT("key %d/%d USB not ready", s_key_no, s_total_keys);
        return false;
    }
    bool okd = tud_hid_n_keyboard_report(OTP_KBD_HID_INST, 0, 0, keys);
    KT("key %d/%d USB down %s (tud_hid_n_keyboard_report=%d)", s_key_no, s_total_keys, okd ? "ok" : "FAIL", (int)okd);
    if (!okd) return false;
    s_usb_keys++;
    vTaskDelay(pdMS_TO_TICKS(25));
    for (int i = 0; i < 80 && !kbd_ready() && !over_budget(); i++) vTaskDelay(pdMS_TO_TICKS(5));
    if (!kbd_ready()) {
        KT("key %d/%d USB up not ready", s_key_no, s_total_keys);
        return false;
    }
    bool oku = tud_hid_n_keyboard_report(OTP_KBD_HID_INST, 0, 0, empty);
    KT("key %d/%d USB up %s (tud_hid_n_keyboard_report=%d)", s_key_no, s_total_keys, oku ? "ok" : "FAIL", (int)oku);
    (void)oku;
    vTaskDelay(pdMS_TO_TICKS(20));
    return true;
}

/* One key. If USB fails before the host got ANY key of this code (suspended, bus
 * gone, endpoint dead) the whole code goes out on BLE instead, right away. Once
 * the USB host has received a key, a failure ends the job: moving the rest to BLE
 * would type one code on two transports. */
static bool send_key(uint8_t keycode) {
    s_key_no++;
    if (!s_use_ble) {
        if (send_key_usb(keycode)) return true;
        if (s_usb_keys != 0 || !ble_hid_kbd_ready()) return false;
        ESP_LOGW(TAG, "USB send failed before any key reached the host; typing this code on BLE");
        KT("fallback USB->BLE at key %d/%d (no key had reached USB)", s_key_no, s_total_keys);
        s_use_ble = true;
        s_fell_back = true;
    }
    return send_key_ble(keycode);
}

bool otp_kbd_type_digits(const char *digits6, bool press_enter) {
    if (!digits6 || !any_kbd()) {
        ESP_LOGW(TAG, "no keyboard host (USB or Bluetooth) to type into");
        return false;
    }
    s_deadline_us = esp_timer_get_time() + (int64_t)TYPE_BUDGET_MS * 1000;
    s_usb_keys = 0; s_key_no = 0; s_ok_keys = 0; s_fell_back = false;
    s_total_keys = press_enter ? 1 : 0;
    for (const char *p = digits6; *p; p++) if (hid_keycode_digit(*p)) s_total_keys++;
#ifdef FK_KBD_TRACE
    s_toast[0] = 0; s_toast_err = true;
    KT("job start: %d keys", s_total_keys);
    trace_state("decision");
#endif
    if (!choose_target()) {
        ESP_LOGW(TAG, "no usable keyboard: usb_mounted=%d suspended=%d ble_kbd=%d",
                 (int)tud_mounted(), (int)tud_suspended(), (int)ble_hid_kbd_ready());
#ifdef FK_KBD_TRACE
        snprintf(s_toast, sizeof(s_toast), "No PC: plug USB or pair Bluetooth keyboard [%s]", ble_reason());
#endif
        return false;
    }
    bool ok = true;
    for (const char *p = digits6; *p && ok; p++) {
        uint8_t kc = hid_keycode_digit(*p);
        if (!kc) continue;
        if (!send_key(kc) || over_budget()) {
            ESP_LOGW(TAG, "keydown failed or over budget");
            ok = false;
        } else {
            s_ok_keys++;
        }
    }
    if (ok && press_enter) {
        if (send_key(HID_KEY_ENTER)) s_ok_keys++; else ok = false;
    }
    KT("job end: transport=%s%s keys ok %d/%d result=%s", s_use_ble ? "BLE" : "USB",
       s_fell_back ? " (fell back from USB)" : "", s_ok_keys, s_total_keys, ok ? "OK" : "FAILED");
#ifdef FK_KBD_TRACE
    snprintf(s_toast, sizeof(s_toast), ok ? "Typed via %s%s (%d/%d ok)" : "Typing FAILED via %s%s (%d/%d ok)",
             s_use_ble ? "BLE" : "USB", s_fell_back ? " after USB fail" : "", s_ok_keys, s_total_keys);
    s_toast_err = !ok;
#endif
    if (!ok) return false;
    ESP_LOGI(TAG, "typed OTP via %s HID keyboard", s_use_ble ? "BLE" : "USB");
    return true;
}

bool otp_kbd_enter_enabled(void) { return s_enter; }

esp_err_t otp_kbd_set_enter(bool enabled) {
    s_enter = enabled;
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    uint8_t v = enabled ? 1 : 0;
    e = nvs_set_u8(h, NVS_ENTER, v);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static void load_enter(void) {
    s_enter = true;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t v = 1;
    if (nvs_get_u8(h, NVS_ENTER, &v) == ESP_OK) s_enter = (v != 0);
    nvs_close(h);
}

static void type_account(int idx) {
    const int64_t t_start = esp_timer_get_time();
    totp_account_t a;
    if (!totp_store_get(idx, &a)) {
        ESP_LOGW(TAG, "OTP type: no account at index %d", idx);
        (void)uart_link_send_notice("No account to type", true);
        return;
    }
    if (!any_kbd()) {
        ESP_LOGW(TAG, "OTP type: no keyboard host (usb_mounted=%d suspended=%d ble_kbd=%d)",
                 (int)tud_mounted(), (int)tud_suspended(), (int)ble_hid_kbd_ready());
#ifdef FK_KBD_TRACE
        trace_state("no transport live");
        KT("transport=NONE (usb %s, %s)", !tud_mounted() ? "not mounted" : tud_suspended() ? "suspended" : "not ready", ble_reason());
        snprintf(s_toast, sizeof(s_toast), "No PC: plug USB or pair Bluetooth keyboard [%s]", ble_reason());
        (void)uart_link_send_notice(s_toast, true);
#else
        (void)uart_link_send_notice("No PC: plug USB or pair Bluetooth keyboard", true);
#endif
        return;
    }
    int code;
    if (a.kind == OTP_KIND_HOTP) {
        code = hotp_code(&a);
    } else {
        if (!totp_time_is_set()) {
            ESP_LOGW(TAG, "OTP type: time is not set");
            (void)uart_link_send_notice("Set time before typing TOTP", true);
            return;
        }
        int64_t now = totp_time_unix();
        int left = totp_seconds_left(now);
        if (left > 0 && left < EXPIRE_WAIT_SEC) {
            ESP_LOGI(TAG, "OTP type: waiting for next window");
            (void)uart_link_send_notice("Waiting for next code", false);
            vTaskDelay(pdMS_TO_TICKS((uint32_t)left * 1000 + 250));
        }
        code = totp_code_now(&a, totp_time_unix());
    }
    if (code < 0) {
        ESP_LOGW(TAG, "OTP type: code failed");
        (void)uart_link_send_notice("Could not compute code", true);
        return;
    }
    char digits[8];
    snprintf(digits, sizeof(digits), "%06d", code % 1000000);
    bool ok = otp_kbd_type_digits(digits, s_enter);
    memset(digits, 0, sizeof(digits));
    if (!ok) {
        ESP_LOGW(TAG, "OTP type: keyboard not ready (%d ms)", (int)((esp_timer_get_time() - t_start) / 1000));
#ifdef FK_KBD_TRACE
        (void)uart_link_send_notice(s_toast[0] ? s_toast : "PC not accepting keys (USB/BT idle)", true);
#else
        (void)uart_link_send_notice("PC not accepting keys (USB/BT idle)", true);
#endif
        return;
    }
    if (a.kind == OTP_KIND_HOTP) (void)hotp_advance(idx);
    s_last_type_us = esp_timer_get_time();
    ESP_LOGI(TAG, "OTP typed for account %d in %d ms", idx, (int)((esp_timer_get_time() - t_start) / 1000));
#ifdef FK_KBD_TRACE
    (void)uart_link_send_notice(s_toast[0] ? s_toast : "Code typed", false);
#else
    (void)uart_link_send_notice("Code typed", false);
#endif
}

static void kbd_task(void *arg) {
    (void)arg;
    int idx;
    for (;;) {
        if (xQueueReceive(s_q, &idx, portMAX_DELAY) != pdTRUE) continue;
        s_busy = 1;
        type_account(idx);
        s_busy = 0;
    }
}

bool otp_kbd_request(int idx) {
    if (idx < 0 || idx >= TOTP_MAX_ACCOUNTS) return false;
    totp_account_t a;
    if (!totp_store_get(idx, &a)) {
        (void)uart_link_send_notice("No account to type", true);
        return false;
    }
    int64_t now = esp_timer_get_time();
    if (s_last_type_us && (now - s_last_type_us) < (int64_t)RATE_LIMIT_MS * 1000) {
        ESP_LOGW(TAG, "OTP type: rate limited");
        (void)uart_link_send_notice("Wait a second, then tap again", true);
        return false;
    }
    if (s_busy || (s_q && uxQueueMessagesWaiting(s_q) > 0)) {
        ESP_LOGW(TAG, "OTP type: already in progress");
        (void)uart_link_send_notice("Still typing - wait a second", true);
        return false;
    }
    if (!s_q) return false;
    if (xQueueSend(s_q, &idx, 0) != pdTRUE) {
        (void)uart_link_send_notice("Still typing - wait a second", true);
        return false;
    }
    ESP_LOGI(TAG, "OTP type request accepted idx=%d", idx);
    return true;
}

esp_err_t otp_kbd_init(void) {
    load_enter();
    s_q = xQueueCreate(1, sizeof(int));
    if (!s_q) return ESP_ERR_NO_MEM;
    if (xTaskCreate(kbd_task, "otp_kbd", 3072, NULL, 4, NULL) != pdPASS) {
        vQueueDelete(s_q);
        s_q = NULL;
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "keyboard auto-type ready (enter=%d)", (int)s_enter);
    return ESP_OK;
}
