/*
 * ESP32-S3 USB-FIDO2 LAB + OLED + TOTP + WiFi/BLE admin Web UI.
 * Version 0.7: CTAP2, clientPIN, OLED, TOTP, SoftAP web admin.
 * NFC (PN532) deferred — drivers kept in tree for a future genuine module.
 * Experimental research firmware; do not use for production accounts.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "driver/gpio.h"
#include "bootloader_random.h"
#include "nvs_flash.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "class/hid/hid_device.h"
#include "ctaphid.h"
#include "fido_crypto.h"
#include "fido_pin.h"
#include "ui.h"
#include "totp.h"
#include "lab_console.h"
#include "admin_store.h"
#include "battery.h"
#include "net_mgr.h"
#include "ble_ctrl.h"
#include "web_admin.h"
#include "otp_kbd.h"
#include "ds3231.h"
#include "sdkconfig.h"

static const char *TAG = "fido_lab";

#if defined(CONFIG_FIDO_BOARD_FIDOKEY)
#define PIN_USER_PRESENCE ((gpio_num_t)CONFIG_FIDOKEY_UP_GPIO)
#if CONFIG_FIDOKEY_UP_ACTIVE_HIGH
#define UP_PRESSED_LEVEL 1
#else
#define UP_PRESSED_LEVEL 0
#endif
#elif defined(CONFIG_FIDO_BOARD_ATOMS3U)
#define PIN_USER_PRESENCE GPIO_NUM_41
#define UP_PRESSED_LEVEL 0
#else
#define PIN_USER_PRESENCE GPIO_NUM_0
#define UP_PRESSED_LEVEL 0
#endif

#define LONG_PRESS_MS   1200u
#define MEDIUM_PRESS_MS  550u

static QueueHandle_t usb_incoming;

static const uint8_t fido_report_desc[]={
    0x06,0xd0,0xf1,
    0x09,0x01,
    0xa1,0x01,
    0x09,0x20,
    0x15,0x00,
    0x26,0xff,0x00,
    0x75,0x08,
    0x95,0x40,
    0x81,0x02,
    0x09,0x21,
    0x75,0x08,
    0x95,0x40,
    0x91,0x02,
    0xc0
};

/* Boot keyboard report descriptor (TinyUSB helper). */
static const uint8_t kbd_report_desc[] = {
    TUD_HID_REPORT_DESC_KEYBOARD()
};

#define ITF_NUM_FIDO 0
#define ITF_NUM_KBD  1
#define EPNUM_FIDO_OUT 0x01
#define EPNUM_FIDO_IN  0x81
#define EPNUM_KBD_IN   0x82

#define CONFIG_DESC_LEN (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_HID_DESC_LEN)
static const uint8_t fido_config_desc[]={
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, CONFIG_DESC_LEN, 0x00, 100),
    /* FIDO CTAP HID */
    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_FIDO, 0, HID_ITF_PROTOCOL_NONE,
                             sizeof(fido_report_desc), EPNUM_FIDO_OUT, EPNUM_FIDO_IN, 64, 5),
    /* Keyboard for TOTP/HOTP auto-type */
    TUD_HID_DESCRIPTOR(ITF_NUM_KBD, 0, HID_ITF_PROTOCOL_KEYBOARD,
                       sizeof(kbd_report_desc), EPNUM_KBD_IN, 8, 10)
};

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
    if (instance == ITF_NUM_KBD) return kbd_report_desc;
    return fido_report_desc;
}
uint16_t tud_hid_get_report_cb(uint8_t instance,uint8_t report_id,
                               hid_report_type_t report_type,uint8_t *buffer,uint16_t reqlen) {
    (void)instance;(void)report_id;(void)report_type;(void)buffer;(void)reqlen;
    return 0;
}
void tud_hid_set_report_cb(uint8_t instance,uint8_t report_id,
                           hid_report_type_t report_type,uint8_t const *buffer,uint16_t bufsize) {
    (void)report_type;
    if (instance != ITF_NUM_FIDO) return;
    if (report_id!=0 || bufsize!=CTAPHID_FRAME_SIZE || !usb_incoming) return;
    (void)xQueueSend(usb_incoming,buffer,0);
}

static uint32_t rnd32(void *ctx) {
    (void)ctx;
    return esp_random();
}
static void usb_send(const uint8_t frame[CTAPHID_FRAME_SIZE],void *ctx) {
    (void)ctx;
    if (!tud_mounted()) return;
    for (unsigned retry=0;retry<1500 && tud_mounted();retry++) {
        if (tud_hid_n_ready(ITF_NUM_FIDO) &&
            tud_hid_n_report(ITF_NUM_FIDO, 0, frame, CTAPHID_FRAME_SIZE)) return;
        vTaskDelay(pdMS_TO_TICKS(1));
    }
    ESP_LOGW(TAG,"USB TX timeout: host desconectado u ocupado");
}

/* Medium-press on OTP screen: type 6-digit code + Enter (USB keyboard). */
static void otp_autosubmit(void) {
    totp_account_t a;
    int idx = ui_totp_index();
    if (!totp_store_get(idx, &a)) {
        ui_show_err(0x2E);
        return;
    }
    int code;
    if (a.kind == OTP_KIND_HOTP) {
        code = hotp_code(&a);
    } else {
        if (!totp_time_is_set()) {
            ui_show_err(0x2D);
            return;
        }
        code = totp_code_now(&a, totp_time_unix());
    }
    if (code < 0) {
        ui_show_err(0x2F);
        return;
    }
    char digits[8];
    snprintf(digits, sizeof(digits), "%06d", code % 1000000);
    if (!otp_kbd_type_digits(digits, true)) {
        ui_show_err(0x01);
        return;
    }
    if (a.kind == OTP_KIND_HOTP) {
        (void)hotp_advance(idx);
    }
    ui_show_ok("typed");
}

#define FIDO_DEFAULT_PIN "CHANGE_ME_DEFAULT_PIN"
#define FIDO_LEGACY_PIN  "CHANGE_ME_LEGACY_PIN"

void app_main(void) {
    esp_reset_reason_t rr = esp_reset_reason();
    ESP_LOGW(TAG, "reset reason=%d (1=power 3=SW 9=brownout 14=USB)", (int)rr);
    if (rr == ESP_RST_BROWNOUT) {
        ESP_LOGE(TAG, "BROWNOUT: LiPo on 5V pin is too weak for WiFi — use 3.3V LDO or 5V boost");
    }

    /* OLED clock in local AM/PM (India IST). TOTP still uses Unix/UTC internally. */
    setenv("TZ", "IST-5:30", 1);
    tzset();

    gpio_config_t button={
        .pin_bit_mask=1ULL<<PIN_USER_PRESENCE,
        .mode=GPIO_MODE_INPUT,
#if UP_PRESSED_LEVEL == 1
        .pull_up_en=GPIO_PULLUP_DISABLE,
        .pull_down_en=GPIO_PULLDOWN_ENABLE,
#else
        .pull_up_en=GPIO_PULLUP_ENABLE,
        .pull_down_en=GPIO_PULLDOWN_DISABLE,
#endif
        .intr_type=GPIO_INTR_DISABLE
    };
    ESP_ERROR_CHECK(gpio_config(&button));
    ESP_LOGI(TAG, "UP touch I/O GPIO%d active_%s",
             (int)PIN_USER_PRESENCE, UP_PRESSED_LEVEL ? "high" : "low");

    usb_incoming=xQueueCreate(32,CTAPHID_FRAME_SIZE);
    if (!usb_incoming) {ESP_LOGE(TAG,"Sin RAM para USB RX");abort();}

    bootloader_random_enable();
    /* nvs_flash may already be inited by fc_init; ensure base partition ready first */
    esp_err_t nvs_e = nvs_flash_init();
    if (nvs_e == ESP_ERR_NVS_NO_FREE_PAGES || nvs_e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_e);

    if (ui_start()) ESP_LOGI(TAG, "OLED UI online");
    else ESP_LOGW(TAG, "Continuing without OLED");

    /* NFC: pn532_*.c kept for future genuine PN532 — no boot probe (clone HW-147C unsuitable). */
    ESP_LOGI(TAG, "NFC deferred (await real PN532)");

    if (battery_init() != ESP_OK) ESP_LOGW(TAG, "battery monitor init failed");
    else ui_show_idle();

    if (ds3231_init() == ESP_OK) {
        if (ds3231_apply_to_system() != ESP_OK)
            ESP_LOGW(TAG, "CMOS present but no valid time yet (wait for Wi‑Fi/SNTP)");
    } else {
        ESP_LOGW(TAG, "DS3231 not available");
    }

    if(!fc_init()){
        ESP_LOGE(TAG,"Error en NVS: NO se borran secretos automáticamente");
        abort();
    }
    fp_init();
    ESP_ERROR_CHECK(totp_store_init());
    ESP_ERROR_CHECK(admin_store_init());

    /* Default / migrate FIDO clientPIN (lab) */
    if (!fp_lab_pin_is_set()) {
        if (fp_lab_set_pin(FIDO_DEFAULT_PIN) == ESP_OK)
            ESP_LOGW(TAG, "FIDO PIN set to default (%s)", FIDO_DEFAULT_PIN);
        else
            ESP_LOGE(TAG, "failed to set default FIDO PIN");
    } else if (fp_lab_change_pin(FIDO_LEGACY_PIN, FIDO_DEFAULT_PIN) == ESP_OK) {
        ESP_LOGW(TAG, "FIDO PIN migrated %s → %s", FIDO_LEGACY_PIN, FIDO_DEFAULT_PIN);
    }

    lab_console_start();

    if (net_mgr_start() != ESP_OK) ESP_LOGW(TAG, "WiFi/net start failed");
    else if (web_admin_start() != ESP_OK) ESP_LOGW(TAG, "web admin start failed");
    if (ble_ctrl_init() != ESP_OK) ESP_LOGW(TAG, "BLE init failed");

    ctaphid_t hid;
    ctaphid_init(&hid,usb_send,rnd32,NULL);

    tinyusb_config_t cfg=TINYUSB_DEFAULT_CONFIG();
    cfg.descriptor.full_speed_config=fido_config_desc;
    ESP_ERROR_CHECK(tinyusb_driver_install(&cfg));
    ESP_LOGW(TAG, "LAB ONLY: FIDO2 + TOTP + WebAdmin (v0.7)");
    ui_show_idle();

    uint8_t rx[CTAPHID_FRAME_SIZE];
    bool was_pressed=(gpio_get_level(PIN_USER_PRESENCE)==UP_PRESSED_LEVEL);
    uint32_t press_start_ms=0;
    bool long_fired=false;
    bool was_usb=false;

    while (true) {
        uint32_t now=(uint32_t)(esp_timer_get_time()/1000);
        bool usb=tud_mounted();
        if (usb!=was_usb) {
            was_usb=usb;
            ui_set_usb(usb);
        }
        ui_tick(now);

        if (xQueueReceive(usb_incoming,rx,pdMS_TO_TICKS(10))==pdTRUE) {
            ctaphid_receive(&hid,rx,now);
        }
        ctaphid_tick(&hid,now);

        bool pressed=(gpio_get_level(PIN_USER_PRESENCE)==UP_PRESSED_LEVEL);
        if (pressed && !was_pressed) {
            press_start_ms=now;
            long_fired=false;
        }
        if (pressed && was_pressed && !long_fired &&
            (uint32_t)(now-press_start_ms)>=LONG_PRESS_MS) {
            long_fired=true;
            if (!hid.waiting_for_touch) {
                if (ui_is_totp()) {
                    ui_show_idle();
                    ESP_LOGI(TAG, "TOTP exit");
                } else {
                    ui_show_totp(0);
                    ESP_LOGI(TAG, "TOTP enter");
                }
            }
        }
        if (!pressed && was_pressed) {
            uint32_t dur=(uint32_t)(now-press_start_ms);
            if (!long_fired && dur>75u && dur<LONG_PRESS_MS) {
                if (ui_is_totp()) {
                    if (dur >= MEDIUM_PRESS_MS) {
                        /* ~0.6s: type current TOTP/HOTP + Enter via USB keyboard */
                        otp_autosubmit();
                    } else {
                        ui_totp_next();
                    }
                } else {
                    ESP_LOGI(TAG,"Touch UP on GPIO%d", (int)PIN_USER_PRESENCE);
                    ctaphid_touch(&hid,now);
                }
            }
        }
        was_pressed=pressed;
    }
}
