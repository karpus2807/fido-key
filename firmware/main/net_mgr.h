#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NET_SSID_MAX 32
#define NET_PASS_MAX 64
#define NET_IDENT_MAX 64
#define NET_SAVED_MAX 5
#define NET_CA_MAX 2048
#define NET_AUTH_AUTO 0xFF
#define NET_EAP_PEAP 0
#define NET_EAP_TTLS 1
#define NET_PHASE2_MSCHAPV2 0
#define NET_PHASE2_PAP 1

typedef struct {
    bool ap_up;
    bool sta_up;
    bool sta_enabled; /* station Wi-Fi master switch (NVS sta_en) */
    bool sta_got_ip;
    bool sntp_synced;
    char ap_ssid[NET_SSID_MAX + 1];
    char ap_ip[16];
    char sta_ssid[NET_SSID_MAX + 1];
    char sta_ip[16];
    char sta_gw[16];
    int8_t rssi;
    int ap_clients;
    int sta_status; /* wifi_err_reason-ish / custom */
} net_status_t;

typedef struct {
    char ssid[NET_SSID_MAX + 1];
    int8_t rssi;
    uint8_t authmode;
} net_scan_ap_t;

typedef struct {
    char ssid[NET_SSID_MAX + 1];
    char password[NET_PASS_MAX + 1];
    char identity[NET_IDENT_MAX + 1];
    char username[NET_IDENT_MAX + 1];
    char anonymous[NET_IDENT_MAX + 1];
    uint8_t authmode;     /* wifi_auth_mode_t, or NET_AUTH_AUTO to detect */
    uint8_t eap;          /* NET_EAP_PEAP or NET_EAP_TTLS */
    uint8_t phase2;       /* NET_PHASE2_MSCHAPV2 or NET_PHASE2_PAP */
    uint8_t hidden;
    uint8_t enterprise;
    uint8_t validate_ca;
} net_sta_cfg_t;

esp_err_t net_mgr_start(void);
void net_mgr_get_status(net_status_t *out);
/* Factory reset only: take the net state lock (bounded) and keep it, so no Wi-Fi
 * profile NVS write is in flight while NVS is erased. True if taken. */
bool net_mgr_quiesce(uint32_t ms);

esp_err_t net_mgr_wifi_scan(net_scan_ap_t *out, int max, int *count);
esp_err_t net_mgr_request_scan(void);
bool net_mgr_take_scan(net_scan_ap_t *out, int max, int *count);
bool net_mgr_take_notice(char *msg, size_t msg_len, bool *err);
esp_err_t net_mgr_sta_connect(const char *ssid, const char *pass);
esp_err_t net_mgr_sta_connect_cfg(const net_sta_cfg_t *cfg);
esp_err_t net_mgr_sta_disconnect(void);
typedef struct {
    char ssid[NET_SSID_MAX + 1];
    uint8_t authmode;
    uint8_t enterprise;
    uint8_t connected;
} net_saved_info_t;

int net_mgr_get_saved(net_saved_info_t *out, int max);
esp_err_t net_mgr_sta_forget(void);
esp_err_t net_mgr_sta_forget_ssid(const char *ssid);
esp_err_t net_mgr_sta_set_ca_cert(const char *pem, size_t len);

esp_err_t net_mgr_ap_set(const char *ssid, const char *pass, bool enable);
esp_err_t net_mgr_ap_set_pass(const char *pass);
esp_err_t net_mgr_sta_enable(bool enable);
bool net_mgr_sta_enabled(void);
esp_err_t net_mgr_sntp_resync(void);
bool net_mgr_sntp_ok(void);
bool net_mgr_auth_is_enterprise(uint8_t authmode);

#ifdef __cplusplus
}
#endif
