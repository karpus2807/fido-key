#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HW-147C SPI: DIP SEL0=0 SEL1=1 (SW1 OFF, SW2 ON).
 * Wire SPI header: SCK/MOSI/MISO/SS (+ RST/IRQ). */

typedef struct {
    int sck_gpio;
    int mosi_gpio;
    int miso_gpio;
    int ss_gpio;
    int hz;          /* clock Hz; 0 → 100000 */
    bool lsb_first;  /* PN532 datasheet: LSB first */
} pn532_spi_cfg_t;

esp_err_t pn532_spi_init(const pn532_spi_cfg_t *cfg);
void pn532_spi_deinit(void);
uint32_t pn532_spi_get_firmware_version(void);

#ifdef __cplusplus
}
#endif
