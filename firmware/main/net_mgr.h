#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NET_SSID_MAX 32
#define NET_PASS_MAX 64

typedef struct {
    bool ap_up;
    bool sta_up;
    bool sta_got_ip;
    bool sntp_synced;
    char ap_ssid[NET_SSID_MAX + 1];
    char ap_ip[16];
    char sta_ssid[NET_SSID_MAX + 1];
    char sta_ip[16];
    int8_t rssi;
    int sta_status; /* wifi_err_reason-ish / custom */
} net_status_t;

typedef struct {
    char ssid[NET_SSID_MAX + 1];
    int8_t rssi;
    uint8_t authmode;
} net_scan_ap_t;

esp_err_t net_mgr_start(void);
void net_mgr_get_status(net_status_t *out);

esp_err_t net_mgr_wifi_scan(net_scan_ap_t *out, int max, int *count);
esp_err_t net_mgr_sta_connect(const char *ssid, const char *pass);
esp_err_t net_mgr_sta_disconnect(void);
esp_err_t net_mgr_sta_forget(void);

esp_err_t net_mgr_ap_set(const char *ssid, const char *pass, bool enable);
esp_err_t net_mgr_sntp_resync(void);
bool net_mgr_sntp_ok(void);

#ifdef __cplusplus
}
#endif
