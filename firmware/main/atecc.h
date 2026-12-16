#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ATECC608B (0x60) on whichever shared I2C bus answers: I2C1 first, then I2C0.
 * atecc_init() is detection only (wake, info, serial, lock status, one random without
 * seed update). The other calls below are thin, lock-holding wrappers used by
 * fk_secure.c / fk_provision.c. None of them runs automatically: the write/lock
 * wrappers are only reached from the explicit provisioning web action. */
esp_err_t atecc_init(void);
bool atecc_ready(void);
/* Which bus the chip answered on ("I2C1 SDA8/SCL9" / "I2C0 SDA21/SCL47"), or "none". */
const char *atecc_bus_name(void);
bool atecc_config_locked(void);
bool atecc_data_locked(void);
/* 9-byte serial number read at detection (not secret, but only log it masked). */
bool atecc_serial(uint8_t out[9]);
/* Re-read the lock bytes from the chip (after provisioning steps). */
esp_err_t atecc_refresh_lock_state(void);

/* Read-only helpers. */
esp_err_t atecc_read_config(uint8_t out[128]);
/* MAC command, mode 0x00: SHA-256(Key[slot] || challenge || ...), see fk_secure.c. */
esp_err_t atecc_mac(uint16_t slot, const uint8_t challenge[32], uint8_t out[32]);
/* Real random only after the config zone is locked; ESP_ERR_INVALID_STATE before. */
esp_err_t atecc_random(uint8_t out[32]);
esp_err_t atecc_get_pubkey(uint16_t slot, uint8_t pub[64]);
esp_err_t atecc_sign(uint16_t slot, const uint8_t digest[32], uint8_t sig[64]);
esp_err_t atecc_counter_read(uint16_t id, uint32_t *value);
esp_err_t atecc_counter_increment(uint16_t id, uint32_t *value);

/* Irreversible / state-changing helpers. Only fk_provision.c calls these. */
esp_err_t atecc_lock_config_crc(const uint8_t expected_config[128]);
esp_err_t atecc_write_slot32(uint16_t slot, const uint8_t data[32]);
esp_err_t atecc_genkey(uint16_t slot, uint8_t pub[64]);
esp_err_t atecc_lock_data(void);

#ifdef __cplusplus
}
#endif
