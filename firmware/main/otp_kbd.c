#include "otp_kbd.h"

#include "class/hid/hid_device.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tusb.h"

static const char *TAG = "otp_kbd";

static uint8_t hid_keycode_digit(char c) {
    /* USB HID usage IDs for main keyboard */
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
        ESP_LOGW(TAG, "USB not mounted — plug OTG for keyboard type");
        return false;
    }
    for (const char *p = digits6; *p; p++) {
        uint8_t kc = hid_keycode_digit(*p);
        if (!kc) continue;
        if (!send_key(kc)) {
            ESP_LOGW(TAG, "keydown failed at '%c'", *p);
            return false;
        }
    }
    if (press_enter) {
        if (!send_key(HID_KEY_ENTER)) return false;
    }
    ESP_LOGI(TAG, "typed OTP via HID keyboard");
    return true;
}
