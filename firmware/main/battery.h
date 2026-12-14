#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_master.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BAT_UNKNOWN = 0,
    BAT_DISCHARGING, /* running from battery */
    BAT_CHARGING,    /* USB in, TP4056 charging */
    BAT_FULL,        /* USB in, charge complete */
} bat_state_t;

typedef struct {
    bool ready;
    bat_state_t state;
    int percent;     /* 0–100 estimate */
    int mv;          /* battery millivolts */
    bool usb_power;  /* charge input present (CHRG/STDBY activity) */
    bool max17048;   /* true if fuel gauge chip is present */
} bat_status_t;

/*
 * MAX17043/44 fuel gauge on dedicated I2C: SDA=GPIO8, SCL=GPIO9.
 * The DS3231 stays on 21/47. Addrs 0x36 / 0x32. The ATECC608B (0x60) may share this bus.
 * Fallback: GPIO4 ADC + GPIO5 CHRG# + GPIO6 STDBY#.
 */
esp_err_t battery_init(void);
void battery_poll(void);
void battery_get(bat_status_t *out);
const char *battery_state_str(bat_state_t s);
/* Shared I2C1 (GPIO8/9) handle, created on demand; valid even when no fuel gauge is fitted. */
i2c_master_bus_handle_t battery_i2c_bus(void);

#ifdef __cplusplus
}
#endif
