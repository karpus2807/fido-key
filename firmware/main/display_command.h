#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    DISPLAY_CMD_APPROVE,
    DISPLAY_CMD_REJECT,
    DISPLAY_CMD_WIFI,
    DISPLAY_CMD_BLE,
    DISPLAY_CMD_REFRESH,
    DISPLAY_CMD_WIFI_SCAN,
    DISPLAY_CMD_WIFI_DISCONNECT,
    DISPLAY_CMD_WIFI_CONNECT,
    DISPLAY_CMD_WIFI_FORGET,
    DISPLAY_CMD_TOTP_ADD,
    DISPLAY_CMD_TOTP_DEL,
    DISPLAY_CMD_PIN_CHANGE,
    DISPLAY_CMD_BLE_SCAN,
    DISPLAY_CMD_BLE_CONNECT,
    DISPLAY_CMD_BLE_DISCONNECT,
    DISPLAY_CMD_BLE_FORGET,
    DISPLAY_CMD_BLE_PAIR,
    DISPLAY_CMD_BLE_PASSKEY,
    DISPLAY_CMD_READY,
    DISPLAY_CMD_PIN_SET,
    DISPLAY_CMD_AP_PASS,
    DISPLAY_CMD_OTP_TYPE,
    DISPLAY_CMD_TYPE_ENTER,
    DISPLAY_CMD_STA_ENABLE,
    DISPLAY_CMD_UNLOCK,   /* boot unlock: {"cmd":"unlock","pin":"..."} -> pin_new */
    DISPLAY_CMD_LOCK,
} display_command_type_t;

typedef struct {
    display_command_type_t type;
    bool enabled;
    uint32_t nonce;
    char ssid[33];
    char password[65];
    char identity[65];
    char username[65];
    char anonymous[65];
    uint8_t authmode;
    uint8_t eap;
    uint8_t phase2;
    uint8_t hidden;
    uint8_t enterprise;
    uint8_t validate_ca;
    char name[48];
    char issuer[40];
    char account[48];
    char secret[89];
    char pin_old[73];
    char pin_new[73];
    uint8_t digits;
    uint16_t period;
    uint8_t kind; /* 0=TOTP, 1=HOTP */
    int index;
    uint64_t counter;
    char addr[18];
    uint32_t passkey;
} display_command_t;

bool display_command_parse(const char *json, display_command_t *out);
bool display_json_quote(const char *text, char *out, size_t out_size);
