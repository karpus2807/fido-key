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

static const char *TAG = "otp_kbd";
static const char *NVS_NS = "otp_kbd";
static const char *NVS_ENTER = "enter";

#define RATE_LIMIT_MS 2000
#define EXPIRE_WAIT_SEC 5

static QueueHandle_t s_q;
static bool s_enter = true;
static int64_t s_last_type_us;
static volatile int s_busy;

static uint8_t hid_keycode_digit(char c) {
    if (c == '0') return HID_KEY_0;
    if (c >= '1' && c <= '9') return (uint8_t)(HID_KEY_1 + (c - '1'));
    return 0;
}

static bool kbd_ready(void) {
    return tud_mounted() && tud_hid_n_ready(OTP_KBD_HID_INST);
}

static bool send_key(uint8_t keycode) {
    uint8_t empty[6] = {0};
    uint8_t keys[6] = {keycode, 0, 0, 0, 0, 0};
    for (int i = 0; i < 80 && !kbd_ready(); i++) vTaskDelay(pdMS_TO_TICKS(5));
    if (!kbd_ready()) return false;
    if (!tud_hid_n_keyboard_report(OTP_KBD_HID_INST, 0, 0, keys)) return false;
    vTaskDelay(pdMS_TO_TICKS(25));
    for (int i = 0; i < 80 && !kbd_ready(); i++) vTaskDelay(pdMS_TO_TICKS(5));
    if (!kbd_ready()) return false;
    (void)tud_hid_n_keyboard_report(OTP_KBD_HID_INST, 0, 0, empty);
    vTaskDelay(pdMS_TO_TICKS(20));
    return true;
}

bool otp_kbd_type_digits(const char *digits6, bool press_enter) {
    if (!digits6 || !tud_mounted()) {
        ESP_LOGW(TAG, "USB not mounted — plug the device to type");
        return false;
    }
    for (const char *p = digits6; *p; p++) {
        uint8_t kc = hid_keycode_digit(*p);
        if (!kc) continue;
        if (!send_key(kc)) {
            ESP_LOGW(TAG, "keydown failed");
            return false;
        }
    }
    if (press_enter) {
        if (!send_key(HID_KEY_ENTER)) return false;
    }
    ESP_LOGI(TAG, "typed OTP via HID keyboard");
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
    totp_account_t a;
    if (!totp_store_get(idx, &a)) {
        ESP_LOGW(TAG, "OTP type: no account at index %d", idx);
        (void)uart_link_send_notice("No account to type", true);
        return;
    }
    if (!tud_mounted()) {
        ESP_LOGW(TAG, "OTP type: USB not mounted");
        (void)uart_link_send_notice("Plug USB to type the code", true);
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
            vTaskDelay(pdMS_TO_TICKS((uint32_t)(left + 1) * 1000));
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
        ESP_LOGW(TAG, "OTP type: USB keyboard busy");
        (void)uart_link_send_notice("Keyboard busy or unplugged", true);
        return;
    }
    if (a.kind == OTP_KIND_HOTP) (void)hotp_advance(idx);
    s_last_type_us = esp_timer_get_time();
    ESP_LOGI(TAG, "OTP typed for account %d", idx);
    (void)uart_link_send_notice("Code typed", false);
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
    if (!totp_store_get(idx, &a)) return false;
    int64_t now = esp_timer_get_time();
    if (s_last_type_us && (now - s_last_type_us) < (int64_t)RATE_LIMIT_MS * 1000) {
        ESP_LOGW(TAG, "OTP type: rate limited");
        (void)uart_link_send_notice("Wait a moment, then tap again", false);
        return false;
    }
    if (s_busy || (s_q && uxQueueMessagesWaiting(s_q) > 0)) {
        ESP_LOGW(TAG, "OTP type: already in progress");
        return false;
    }
    if (!s_q) return false;
    if (xQueueSend(s_q, &idx, 0) != pdTRUE) return false;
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
