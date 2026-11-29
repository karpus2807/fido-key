#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Phase 2 bring-up only: I2C probe + GetFirmwareVersion.
 * FIDO-over-NFC transport is NOT implemented here yet. */

typedef struct {
    int sda_gpio;
    int scl_gpio;
    uint32_t clk_hz;
    int i2c_port; /* I2C_NUM_0 or I2C_NUM_1 */
    uint8_t addr; /* 0 = auto 0x24 then 0x28 */
} pn532_i2c_cfg_t;

esp_err_t pn532_i2c_init(const pn532_i2c_cfg_t *cfg);
void pn532_i2c_deinit(void);

/* Quick probe of common addresses. */
int pn532_i2c_scan(void);

/* True if 7-bit addr ACKs on the open NFC I2C bus. */
bool pn532_i2c_probe_addr(uint8_t addr);

/* Full 7-bit bus scan 0x08..0x77 (feeds delays to avoid WDT). */
int pn532_i2c_scan_full(void);

/* Optional: hold RST GPIO low then high (active-low reset). Pass -1 to skip. */
void pn532_pulse_rst(int rst_gpio);

/* Returns packed (IC<<24)|(Ver<<16)|(Rev<<8)|Support, or 0 on failure. */
uint32_t pn532_get_firmware_version(void);

/* Re-bind device address after bus init (0x24 / 0x28). */
esp_err_t pn532_i2c_set_addr(uint8_t addr);

bool pn532_i2c_ready(void);

/* MFRC522/Si512-style register read (not PN532 framing).
 * VersionReg=0x37 → 0x91/0x92 typical MFRC522; other non-0x00/FF = RC522-class. */
esp_err_t pn532_i2c_read_reg(uint8_t reg, uint8_t *val);

#ifdef __cplusplus
}
#endif
