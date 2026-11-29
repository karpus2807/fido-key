#pragma once
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool enabled;
    bool advertising;
    bool connected;
    char name[32];
    char addr[18];
} ble_status_t;

esp_err_t ble_ctrl_init(void);
esp_err_t ble_ctrl_enable(bool on);
esp_err_t ble_ctrl_advertise(bool on);
esp_err_t ble_ctrl_set_name(const char *name);
void ble_ctrl_get_status(ble_status_t *out);

#ifdef __cplusplus
}
#endif
