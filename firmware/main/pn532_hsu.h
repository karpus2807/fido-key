#pragma once
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HW-147C / NXP: SDA pad = HSU_TX, SCL pad = HSU_RX in HSU mode.
 * DIP must be HSU: SW1 both = 0. Baud 115200 8N1. */

typedef struct {
    int tx_gpio; /* ESP TX → module SCL/HSU_RX */
    int rx_gpio; /* ESP RX ← module SDA/HSU_TX */
} pn532_hsu_cfg_t;

esp_err_t pn532_hsu_init(const pn532_hsu_cfg_t *cfg);
void pn532_hsu_deinit(void);
uint32_t pn532_hsu_get_firmware_version(void);

#ifdef __cplusplus
}
#endif
