#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_master.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Shared I2C0: SDA=GPIO21 / SCL=GPIO47 (DS3231 0x68, its EEPROM 0x57; ATECC608B 0x60 if fitted). */
#define I2C0_SDA_GPIO 21
#define I2C0_SCL_GPIO 47
/* Shared I2C1: SDA=GPIO8 / SCL=GPIO9 (MAX17043 0x36 fuel gauge and/or ATECC608B 0x60). */
#define I2C1_SDA_GPIO 8
#define I2C1_SCL_GPIO 9

/* Create I2C0 once and return the shared handle (NULL if the bus could not be created). */
i2c_master_bus_handle_t i2c_bus0_get(void);

/* Create I2C1 once and return the shared handle (NULL if the bus could not be created).
 * The bus is never deleted again, even when no device answers on it. */
i2c_master_bus_handle_t i2c_bus1_get(void);

/*
 * Per-bus recursive lock. EVERY user of a shared bus (DS3231, MAX17043, ATECC HAL,
 * i2cscan) must hold it around each transaction, so a scan or an ATECC wake pulse can
 * never interleave with another task's register access. Returns false on timeout.
 */
bool i2c_bus_lock(i2c_master_bus_handle_t bus, uint32_t timeout_ms);
void i2c_bus_unlock(i2c_master_bus_handle_t bus);

/* Probe with a timeout that rides out flash-cache / Wi-Fi start-up stalls (see i2c_bus.c).
 * Takes the bus lock itself. ESP_OK = ACK, ESP_ERR_NOT_FOUND = NACK, ESP_ERR_TIMEOUT = bus stuck. */
esp_err_t i2c_bus_probe(i2c_master_bus_handle_t bus, uint8_t addr);

/*
 * ATECC608B wake sequence (read-only): SDA low >= 60 us via an 8-bit all-zero address
 * (general-call write at 100 kHz ~ 90 us), wait tWHI (1.5 ms), then read the 4-byte wake
 * status packet from 0x60. Expected packet: 04 11 33 43.
 *   dev     : an existing handle for 0x60 on this bus, or NULL to use a temporary one.
 *   resp    : receives up to 4 bytes (may be NULL).
 *   rx_err  : receives the I2C error of the read (may be NULL).
 * Returns ESP_OK only for a valid wake packet; ESP_ERR_NOT_FOUND = no ACK;
 * ESP_ERR_INVALID_RESPONSE = something answered with other bytes.
 */
esp_err_t i2c_bus_atecc_wake(i2c_master_bus_handle_t bus, i2c_master_dev_handle_t dev,
                             uint8_t resp[4], esp_err_t *rx_err);
/* Put an awake ATECC608B back to sleep (word address 0x01). Same dev rules as above. */
void i2c_bus_atecc_sleep(i2c_master_bus_handle_t bus, i2c_master_dev_handle_t dev);
/* Serialises a whole ATECC command sequence against the scan's wake/sleep (recursive). */
bool i2c_bus_atecc_lock(uint32_t timeout_ms);
void i2c_bus_atecc_unlock(void);

/* Read-only probe of 0x08..0x77 on an existing bus after an ATECC wake attempt; logs every
 * responder and reports 0x60/0x68/0x57/0x36 explicitly. Returns count. */
int i2c_bus_scan(i2c_master_bus_handle_t bus, const char *name);

/* Compatibility wrapper (bus is no longer deleted afterwards): scan of a pin pair. */
int i2c_bus_scan_pins(i2c_port_num_t port, int sda, int scl, const char *name);

#ifdef __cplusplus
}
#endif
