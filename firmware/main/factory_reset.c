#include "factory_reset.h"

#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_ctrl.h"
#include "nvs_flash.h"
#include "uart_link.h"
#include "fido_crypto.h"
#include "net_mgr.h"
#include "totp.h"
#include "driver/uart.h"

static const char *TAG = "factory_reset";

#define BOOT_GPIO           GPIO_NUM_0
#define BOOT_PRESSED_LEVEL  0
#define ARM_WINDOW_MS       5000u
#define HOLD_MS             10000u
#define POLL_MS             20u

#define WIPE_MAGIC          0xA5F00C0Du
#define CONFIRM_WINDOW_MS   10000u
#define CONFIRM_RETRY_MS    400u
#define CONFIRM_MIN_WAIT_MS 1500u

static RTC_NOINIT_ATTR uint32_t s_wipe_magic;
static RTC_NOINIT_ATTR uint32_t s_wipe_check;

static bool boot_pressed(void) {
    return gpio_get_level(BOOT_GPIO) == BOOT_PRESSED_LEVEL;
}

static void mark_wipe_pending(void) {
    s_wipe_magic = WIPE_MAGIC;
    s_wipe_check = ~WIPE_MAGIC;
}

static bool consume_wipe_pending(void) {
    const bool pending = (s_wipe_magic == WIPE_MAGIC && s_wipe_check == (uint32_t)~WIPE_MAGIC);
    s_wipe_magic = 0;
    s_wipe_check = 0;
    return pending && esp_reset_reason() == ESP_RST_SW;
}

static void wipe_and_restart(void) {
    ESP_LOGW(TAG, "erasing NVS, rebooting display, then restart");
    /* Same user-triggered path; only make the erase safe: run above the other
     * tasks and hold the locks of the NVS writers (Wi-Fi profiles, OTP store,
     * FIDO root/PIN state) so none is mid-write when NVS is deinitialised.
     * The locks are never released: the device restarts below. Bounded waits,
     * so a stuck task cannot block the reset. */
    vTaskPrioritySet(NULL, configMAX_PRIORITIES - 1);
    const bool q_net = net_mgr_quiesce(3000);
    const bool q_otp = totp_store_quiesce(3000);
    const bool q_fc = fc_state_lock_timeout(3000);
    if (!q_net || !q_otp || !q_fc)
        ESP_LOGW(TAG, "quiesce timeout (net=%d otp=%d fido=%d); erasing anyway", q_net, q_otp, q_fc);
    vTaskDelay(pdMS_TO_TICKS(50)); /* let any small unlocked write (BLE/admin prefs) finish */
    /* Stage A: erase the old plaintext copies FIRST, so a power cut in the middle can
     * never let the boot-time migration copy old secrets back into the new stores. */
    esp_err_t err;
    static const char *const old_parts[] = { "nvs_old", "otp_old" };
    for (size_t i = 0; i < sizeof(old_parts) / sizeof(old_parts[0]); i++) {
        (void)nvs_flash_deinit_partition(old_parts[i]);
        err = nvs_flash_erase_partition(old_parts[i]);
        if (err != ESP_OK && err != ESP_ERR_NOT_FOUND)
            ESP_LOGE(TAG, "%s erase failed (%s)", old_parts[i], esp_err_to_name(err));
    }
    (void)nvs_flash_deinit();
    err = nvs_flash_erase();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS erase failed (%s)", esp_err_to_name(err));
    }
    /* SUR-65: OTP accounts live in their own partition; a factory reset clears it too. */
    (void)nvs_flash_deinit_partition("otpstore");
    err = nvs_flash_erase_partition("otpstore");
    if (err != ESP_OK && err != ESP_ERR_NOT_FOUND) {
        ESP_LOGE(TAG, "otpstore erase failed (%s)", esp_err_to_name(err));
    }
    mark_wipe_pending();
    if (uart_link_reboot_display() != ESP_OK) {
        ESP_LOGW(TAG, "display reboot command failed; display may stay up");
    }
    (void)uart_wait_tx_done(UART_NUM_1, pdMS_TO_TICKS(100));
    vTaskDelay(pdMS_TO_TICKS(80));
    ESP_LOGW(TAG, "esp_restart now");
    esp_restart();
}

static void confirm_task(void *arg) {
    (void)arg;
    const uint32_t t0 = (uint32_t)(esp_timer_get_time() / 1000);
    bool led_armed = false;
    bool ready_seen = false;
    int sent = 0;

    ESP_LOGW(TAG, "first boot after factory wipe: waiting for display, then confirm");

    for (;;) {
        const uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
        const uint32_t elapsed = now - t0;

        if (uart_link_take_ready()) {
            ready_seen = true;
            ESP_LOGI(TAG, "display ready after wipe (%u ms)", (unsigned)elapsed);
        }

        if (!led_armed && (ready_seen || elapsed >= CONFIRM_MIN_WAIT_MS)) {
            led_ctrl_reset_complete();
            led_armed = true;
        }
        if (led_armed) {
            led_ctrl_update(false, false, false, now);
            uart_link_resend_led();
            if (sent < 8 && uart_link_send_msg("Reset complete") == ESP_OK) {
                sent++;
            }
        }

        if (elapsed >= CONFIRM_WINDOW_MS) {
            break;
        }
        if (ready_seen && sent >= 5 && led_armed &&
            elapsed >= (CONFIRM_MIN_WAIT_MS + 3000u)) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(CONFIRM_RETRY_MS));
    }

    ESP_LOGI(TAG, "wipe confirmation finished (msg sent %d times, display ready=%d)",
             sent, ready_seen ? 1 : 0);
    vTaskDelete(NULL);
}

static void factory_reset_task(void *arg) {
    (void)arg;
    const uint32_t t0 = (uint32_t)(esp_timer_get_time() / 1000);
    bool holding = false;
    bool complete = false;      /* 10 s reached; wipe fires when BOOT is released */
    uint32_t hold_start = 0;
    int last_cd = 99;
    uint32_t last_cd_ms = 0;

    for (;;) {
        const uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
        const bool pressed = boot_pressed();

        if (!holding) {
            if (pressed && (now - t0) <= ARM_WINDOW_MS) {
                holding = true;
                complete = false;
                hold_start = now;
                last_cd = 99;
                led_ctrl_factory_wipe(true);
                ESP_LOGW(TAG, "BOOT hold started; keep holding 10 s to wipe NVS");
            } else if ((now - t0) > ARM_WINDOW_MS) {
                break;
            }
        } else if (!pressed) {
            if (complete) {
                /* Released after the full 10 s: wipe, reboot display, restart S3.
                 * Restarting only after release also keeps GPIO0 high, so the S3
                 * cannot fall into ROM download mode on the restart. */
                ESP_LOGW(TAG, "BOOT released after full hold; wiping");
                uart_link_send_countdown(0);
                wipe_and_restart();
            }
            led_ctrl_factory_wipe(false);
            uart_link_send_countdown(-1);
            ESP_LOGI(TAG, "BOOT released after %u ms; wipe cancelled",
                     (unsigned)(now - hold_start));
            holding = false;
            if ((now - t0) > ARM_WINDOW_MS) {
                break;
            }
        } else if (!complete && (now - hold_start) >= HOLD_MS) {
            complete = true;
            ESP_LOGW(TAG, "BOOT held 10 s; release BOOT now to wipe");
        }

        if (holding) {
            const uint32_t held = now - hold_start;
            int cd = complete ? 0 : (int)((HOLD_MS - held + 999u) / 1000u);
            /* Send on change, and re-send every 500 ms so a dropped byte self-heals. */
            if (cd != last_cd || (uint32_t)(now - last_cd_ms) >= 500u) {
                if (cd != last_cd) ESP_LOGI(TAG, "countdown %d", cd);
                uart_link_send_countdown(cd);
                last_cd = cd;
                last_cd_ms = now;
            }
            led_ctrl_update(false, false, false, now);
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
    }

    vTaskDelete(NULL);
}

void factory_reset_start(void) {
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << BOOT_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "failed to configure BOOT GPIO%d (%s)",
                 (int)BOOT_GPIO, esp_err_to_name(err));
        return;
    }

    if (xTaskCreate(factory_reset_task, "factory_rst", 3072, NULL, 6, NULL) != pdPASS) {
        ESP_LOGE(TAG, "failed to start factory-reset task");
        return;
    }
    ESP_LOGI(TAG, "BOOT GPIO%d: hold within 5 s of start, then 10 s, to wipe NVS",
             (int)BOOT_GPIO);
}

void factory_reset_boot_confirm(void) {
    if (!consume_wipe_pending()) {
        return;
    }
    if (xTaskCreate(confirm_task, "wipe_confirm", 3072, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "failed to start wipe confirmation task");
        /* Still arm the LED so the main loop can show it if the task could not start. */
        led_ctrl_reset_complete();
        (void)uart_link_send_msg("Reset complete");
    }
}
