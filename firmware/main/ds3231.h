#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* DS3231 on I2C SDA=GPIO21 / SCL=GPIO47, addr 0x68.
 * Stores UTC. Absence is normal until the module is fitted. */

esp_err_t ds3231_init(void);
bool ds3231_ready(void);

/* Read/write wall clock as Unix UTC seconds. */
esp_err_t ds3231_get_unix(int64_t *unix_sec);
esp_err_t ds3231_set_unix(int64_t unix_sec);

/* If CMOS has a sane time, push it into ESP + TOTP clock. */
esp_err_t ds3231_apply_to_system(void);

/* Coin-cell health via OSF (not a voltage %). */
bool ds3231_osf_set(void);
/* "ok" | "time_lost" | "missing" */
const char *ds3231_cell_status(void);

#ifdef __cplusplus
}
#endif
