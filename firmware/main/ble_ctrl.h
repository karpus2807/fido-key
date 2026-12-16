#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_CTRL_MAX_CONN 3
#define BLE_CTRL_SCAN_MAX 12
#define BLE_CTRL_BOND_MAX 8

typedef enum {
    BLE_PAIR_NONE = 0,
    BLE_PAIR_CONFIRM = 1,
    BLE_PAIR_DISPLAY = 2,
    BLE_PAIR_ENTRY = 3,
} ble_pair_mode_t;

typedef struct {
    char name[32];
    char addr[18];
    int8_t rssi;
    uint8_t addr_type;
} ble_scan_dev_t;

typedef struct {
    char name[32];
    char addr[18];
    uint8_t connected;
} ble_named_dev_t;

typedef struct {
    bool enabled;
    bool advertising;
    bool scanning;
    bool connected;
    uint8_t conn_count;
    char name[32];
    char addr[18];
    ble_named_dev_t peers[BLE_CTRL_MAX_CONN];
    ble_pair_mode_t pair_mode;
    uint32_t passkey;
    char pair_addr[18];
    char pair_name[32];
    uint32_t seq;
} ble_status_t;

esp_err_t ble_ctrl_init(void);
esp_err_t ble_ctrl_enable(bool on);
esp_err_t ble_ctrl_advertise(bool on);
esp_err_t ble_ctrl_set_name(const char *name);
void ble_ctrl_get_status(ble_status_t *out);
bool ble_ctrl_take_display_approval(uint32_t *nonce);
bool ble_ctrl_take_display_rejection(uint32_t *nonce);

esp_err_t ble_ctrl_scan(void);
void ble_ctrl_get_scan(ble_scan_dev_t *out, int max, int *count);
void ble_ctrl_get_bonds(ble_named_dev_t *out, int max, int *count);
esp_err_t ble_ctrl_connect_addr(const char *addr);
esp_err_t ble_ctrl_disconnect_addr(const char *addr);
esp_err_t ble_ctrl_forget(const char *addr);
esp_err_t ble_ctrl_pair_reply(bool accept);
esp_err_t ble_ctrl_pair_passkey(uint32_t passkey);
void ble_ctrl_poll(void);
/* FIDO GATT service (0xFFFD) helpers used by ctapble.c. */
int ble_ctrl_fido_notify(uint16_t conn, const uint8_t *data, size_t len);
size_t ble_ctrl_fido_frag_len(uint16_t conn);

#ifdef __cplusplus
}
#endif
