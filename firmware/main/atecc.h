#pragma once
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ATECC608B (0x60) on whichever shared I2C bus answers: I2C1 first, then I2C0. Detection only: wake, info,
 * serial number, one random, lock status. Never writes, locks or provisions. */
esp_err_t atecc_init(void);
bool atecc_ready(void);
/* Which bus the chip answered on ("I2C1 SDA8/SCL9" / "I2C0 SDA21/SCL47"), or "none". */
const char *atecc_bus_name(void);

#ifdef __cplusplus
}
#endif
