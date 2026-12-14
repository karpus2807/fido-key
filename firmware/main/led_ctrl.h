#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

void led_ctrl_notify(void);
void led_ctrl_factory_wipe(bool armed);
void led_ctrl_reset_complete(void);
void led_ctrl_update(bool pending, bool pairing, bool battery_low, uint32_t now_ms);
void led_ctrl_rgb(uint8_t *r, uint8_t *g, uint8_t *b);

#ifdef __cplusplus
}
#endif
