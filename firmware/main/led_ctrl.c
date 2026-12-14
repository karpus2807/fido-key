#include "led_ctrl.h"

#include "esp_log.h"
#include "uart_link.h"

static const char *TAG = "led";

/* The RGB LED sits on the display board (Sunton GPIO 4/16/17, active-low).
 * This module owns event priority and blink timing. The display only applies
 * the latest RGB values sent over UART. */

static uint32_t s_notify_start;
static uint32_t s_notify_until;
static bool s_notify_armed;
static uint8_t s_r, s_g, s_b;
static int s_mode = -1;
static bool s_factory_wipe;
static bool s_reset_complete_armed;
static uint32_t s_reset_complete_until;
static uint32_t s_reset_led_kick;

static void apply(uint8_t r, uint8_t g, uint8_t b, int mode) {
    s_r = r;
    s_g = g;
    s_b = b;
    if (mode != s_mode) {
        s_mode = mode;
        if (mode == 0) ESP_LOGI(TAG, "idle (off)");
        else if (mode == 1) ESP_LOGI(TAG, "pending request (fast cyan)");
        else if (mode == 2) ESP_LOGI(TAG, "pairing (blue pulse)");
        else if (mode == 3) ESP_LOGI(TAG, "battery low (slow red)");
        else if (mode == 4) ESP_LOGI(TAG, "notification (short green)");
        else if (mode == 5) ESP_LOGI(TAG, "factory reset (fast red)");
        else if (mode == 6) ESP_LOGI(TAG, "reset complete (solid green)");
    }
    (void)uart_link_send_led(r, g, b);
}

void led_ctrl_factory_wipe(bool armed) {
    s_factory_wipe = armed;
    if (!armed) {
        apply(0, 0, 0, 0);
    }
}

void led_ctrl_reset_complete(void) {
    s_reset_complete_armed = true;
}

void led_ctrl_notify(void) {
    s_notify_armed = true;
}

void led_ctrl_update(bool pending, bool pairing, bool battery_low, uint32_t now_ms) {
    if (s_notify_armed) {
        s_notify_armed = false;
        s_notify_start = now_ms;
        s_notify_until = now_ms + 700;
    }
    if (s_reset_complete_armed) {
        s_reset_complete_armed = false;
        s_reset_complete_until = now_ms + 2500;
        s_reset_led_kick = 0;
    }

    /* Priority: factory-reset hold > pending FIDO request > reset-complete
     * solid green > pairing > battery low > notification > off. */
    if (s_factory_wipe) {
        const bool on = ((now_ms / 100) % 2) == 0;
        apply(on ? 220 : 0, 0, 0, 5);
        return;
    }
    if (pending) {
        const bool on = ((now_ms / 100) % 2) == 0;
        apply(0, on ? 180 : 0, on ? 180 : 0, 1);
        return;
    }
    if (s_reset_complete_until && (int32_t)(now_ms - s_reset_complete_until) < 0) {
        apply(0, 200, 0, 6);
        if ((uint32_t)(now_ms - s_reset_led_kick) >= 200u) {
            s_reset_led_kick = now_ms;
            uart_link_resend_led();
        }
        return;
    }
    /* pairing is reserved for an explicit pairing session, not advertising. */
    if (pairing) {
        const uint32_t t = now_ms % 1200;
        const uint8_t v = (uint8_t)((t < 600) ? (t * 180 / 600) : ((1200 - t) * 180 / 600));
        apply(0, 0, v, 2);
        return;
    }
    if (battery_low) {
        const bool on = (now_ms % 2000) < 200;
        apply(on ? 200 : 0, 0, 0, 3);
        return;
    }
    if (s_notify_until && (int32_t)(now_ms - s_notify_until) < 0) {
        const uint32_t elapsed = now_ms - s_notify_start;
        const int slot = (int)(elapsed / 220);
        const bool on = slot < 3 && (elapsed % 220) < 100;
        apply(0, on ? 180 : 0, 0, 4);
        return;
    }
    apply(0, 0, 0, 0);
}

void led_ctrl_rgb(uint8_t *r, uint8_t *g, uint8_t *b) {
    if (r) *r = s_r;
    if (g) *g = s_g;
    if (b) *b = s_b;
}
