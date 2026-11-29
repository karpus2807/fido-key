#include "net_mgr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "battery.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "mdns.h"
#include "nvs.h"
#include "totp.h"

static const char *TAG = "net";
static const char *NVS_NS = "netcfg";

#define DEF_AP_SSID "Fidokey-AP"
#define DEF_AP_PASS "CHANGE_ME_DEFAULT_PIN"
#define LEGACY_AP_PASS "CHANGE_ME_LEGACY_AP_PASS"

#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

static EventGroupHandle_t s_wifi_eg;
static esp_netif_t *s_ap_netif;
static esp_netif_t *s_sta_netif;
static bool s_started;
static bool s_ap_enable = true;
static bool s_sntp_ok;
static char s_ap_ssid[NET_SSID_MAX + 1] = DEF_AP_SSID;
static char s_ap_pass[NET_PASS_MAX + 1] = DEF_AP_PASS;
static char s_sta_ssid[NET_SSID_MAX + 1];
static char s_sta_pass[NET_PASS_MAX + 1];
static int s_retry;

static void load_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t n = sizeof(s_ap_ssid);
    (void)nvs_get_str(h, "ap_ssid", s_ap_ssid, &n);
    n = sizeof(s_ap_pass);
    (void)nvs_get_str(h, "ap_pass", s_ap_pass, &n);
    n = sizeof(s_sta_ssid);
    (void)nvs_get_str(h, "sta_ssid", s_sta_ssid, &n);
    n = sizeof(s_sta_pass);
    (void)nvs_get_str(h, "sta_pass", s_sta_pass, &n);
    uint8_t ap_en = 1;
    if (nvs_get_u8(h, "ap_en", &ap_en) == ESP_OK) s_ap_enable = ap_en != 0;
    nvs_close(h);
}

static esp_err_t save_cfg(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    nvs_set_str(h, "ap_ssid", s_ap_ssid);
    nvs_set_str(h, "ap_pass", s_ap_pass);
    nvs_set_str(h, "sta_ssid", s_sta_ssid);
    nvs_set_str(h, "sta_pass", s_sta_pass);
    nvs_set_u8(h, "ap_en", s_ap_enable ? 1 : 0);
    e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static void on_sntp(struct timeval *tv) {
    (void)tv;
    s_sntp_ok = true;
    int64_t now = (int64_t)time(NULL);
    if (now > 1700000000) {
        (void)totp_time_set_unix(now);
        ESP_LOGI(TAG, "SNTP synced unix=%lld", (long long)now);
    }
}

static void sntp_start(void) {
    if (esp_sntp_enabled()) {
        esp_sntp_restart();
        return;
    }
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_setservername(1, "time.google.com");
    esp_sntp_set_time_sync_notification_cb(on_sntp);
    esp_sntp_init();
    ESP_LOGI(TAG, "SNTP started");
}

static void apply_mode(void) {
    /* Always keep SoftAP up (AP or APSTA) so admin UI works without Wi‑Fi hopping. */
    s_ap_enable = true;
    wifi_mode_t mode = s_sta_ssid[0] ? WIFI_MODE_APSTA : WIFI_MODE_AP;

    ESP_ERROR_CHECK(esp_wifi_set_mode(mode));

    wifi_config_t ap = {0};
    strncpy((char *)ap.ap.ssid, s_ap_ssid, sizeof(ap.ap.ssid) - 1);
    strncpy((char *)ap.ap.password, s_ap_pass, sizeof(ap.ap.password) - 1);
    ap.ap.ssid_len = strlen(s_ap_ssid);
    ap.ap.channel = 6;
    ap.ap.max_connection = 4;
    ap.ap.authmode = strlen(s_ap_pass) >= 8 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));

    if (mode == WIFI_MODE_APSTA && s_sta_ssid[0]) {
        wifi_config_t sta = {0};
        strncpy((char *)sta.sta.ssid, s_sta_ssid, sizeof(sta.sta.ssid) - 1);
        strncpy((char *)sta.sta.password, s_sta_pass, sizeof(sta.sta.password) - 1);
        sta.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta));
    }
}

static void start_mdns(void) {
    static bool once;
    if (once) return;
    if (mdns_init() != ESP_OK) {
        ESP_LOGW(TAG, "mDNS init failed");
        return;
    }
    mdns_hostname_set("fidokey");
    mdns_instance_name_set("Fidokey Admin");
    mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
    once = true;
    ESP_LOGI(TAG, "mDNS http://fidokey.local");
}

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        if (s_sta_ssid[0]) esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        s_sntp_ok = false;
        xEventGroupClearBits(s_wifi_eg, WIFI_CONNECTED_BIT);
        if (s_retry < 8 && s_sta_ssid[0]) {
            s_retry++;
            esp_wifi_connect();
            ESP_LOGW(TAG, "STA retry %d", s_retry);
        } else {
            xEventGroupSetBits(s_wifi_eg, WIFI_FAIL_BIT);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "STA IP " IPSTR "  (also SoftAP http://192.168.4.1  mDNS http://fidokey.local)",
                 IP2STR(&e->ip_info.ip));
        s_retry = 0;
        xEventGroupSetBits(s_wifi_eg, WIFI_CONNECTED_BIT);
        sntp_start();
        start_mdns();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "SoftAP up SSID=%s pass=%s → http://192.168.4.1", s_ap_ssid, s_ap_pass);
        start_mdns();
    }
}

esp_err_t net_mgr_start(void) {
    if (s_started) return ESP_OK;
    load_cfg();

    /* Unique-ish default AP if still factory name */
    if (strcmp(s_ap_ssid, DEF_AP_SSID) == 0) {
        uint8_t mac[6];
        if (esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP) == ESP_OK) {
            snprintf(s_ap_ssid, sizeof(s_ap_ssid), "Fidokey-%02X%02X", mac[4], mac[5]);
        }
    }
    if (strcmp(s_ap_pass, LEGACY_AP_PASS) == 0 || !s_ap_pass[0]) {
        strncpy(s_ap_pass, DEF_AP_PASS, sizeof(s_ap_pass) - 1);
        s_ap_pass[sizeof(s_ap_pass) - 1] = 0;
        save_cfg();
        ESP_LOGW(TAG, "SoftAP password set to lab default");
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_ap_netif = esp_netif_create_default_wifi_ap();
    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_wifi_eg = xEventGroupCreate();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL));

    /* Weak battery / 5V-from-LiPo: lower TX before SoftAP to cut brownout risk */
    bat_status_t bat;
    battery_poll();
    battery_get(&bat);
    bool weak_rail = (bat.percent >= 0 && bat.mv > 0 && bat.mv < 3700 && !bat.usb_power);
    if (weak_rail) {
        ESP_LOGW(TAG, "weak battery %dmV — delaying WiFi 800ms, TX=8dBm", bat.mv);
        vTaskDelay(pdMS_TO_TICKS(800));
    }

    apply_mode();
    ESP_ERROR_CHECK(esp_wifi_start());
    if (weak_rail) {
        esp_wifi_set_max_tx_power(32); /* 8 dBm (quarter-dBm units) */
    } else {
        esp_wifi_set_max_tx_power(60); /* 15 dBm — gentler than max */
    }
    s_started = true;

    ESP_LOGW(TAG, "Web admin: connect WiFi '%s' / '%s' → http://192.168.4.1  login admin/admin",
             s_ap_ssid, s_ap_pass);
    return ESP_OK;
}

void net_mgr_get_status(net_status_t *out) {
    memset(out, 0, sizeof(*out));
    if (!s_started) return;

    wifi_mode_t mode = WIFI_MODE_NULL;
    esp_wifi_get_mode(&mode);
    out->ap_up = (mode == WIFI_MODE_AP || mode == WIFI_MODE_APSTA);
    out->sta_up = (mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA);
    strncpy(out->ap_ssid, s_ap_ssid, sizeof(out->ap_ssid) - 1);
    strncpy(out->sta_ssid, s_sta_ssid, sizeof(out->sta_ssid) - 1);
    out->sntp_synced = s_sntp_ok || totp_time_is_set();

    if (out->ap_up && s_ap_netif) {
        esp_netif_ip_info_t ip;
        if (esp_netif_get_ip_info(s_ap_netif, &ip) == ESP_OK)
            snprintf(out->ap_ip, sizeof(out->ap_ip), IPSTR, IP2STR(&ip.ip));
    }
    if (out->sta_up && s_sta_netif) {
        esp_netif_ip_info_t ip;
        if (esp_netif_get_ip_info(s_sta_netif, &ip) == ESP_OK && ip.ip.addr) {
            out->sta_got_ip = true;
            snprintf(out->sta_ip, sizeof(out->sta_ip), IPSTR, IP2STR(&ip.ip));
        }
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) out->rssi = ap.rssi;
    }
}

esp_err_t net_mgr_wifi_scan(net_scan_ap_t *out, int max, int *count) {
    if (!out || max <= 0 || !count) return ESP_ERR_INVALID_ARG;
    *count = 0;
    wifi_mode_t mode;
    esp_wifi_get_mode(&mode);
    if (mode == WIFI_MODE_AP) {
        /* Need STA interface briefly */
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    }
    wifi_scan_config_t sc = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = false,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 100,
        .scan_time.active.max = 300,
    };
    esp_err_t e = esp_wifi_scan_start(&sc, true);
    if (e != ESP_OK) return e;
    uint16_t n = (uint16_t)max;
    wifi_ap_record_t *recs = calloc((size_t)max, sizeof(wifi_ap_record_t));
    if (!recs) return ESP_ERR_NO_MEM;
    e = esp_wifi_scan_get_ap_records(&n, recs);
    if (e == ESP_OK) {
        for (uint16_t i = 0; i < n; i++) {
            strncpy(out[i].ssid, (char *)recs[i].ssid, NET_SSID_MAX);
            out[i].rssi = recs[i].rssi;
            out[i].authmode = (uint8_t)recs[i].authmode;
        }
        *count = (int)n;
    }
    free(recs);
    return e;
}

esp_err_t net_mgr_sta_connect(const char *ssid, const char *pass) {
    if (!ssid || !ssid[0] || strlen(ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
    strncpy(s_sta_ssid, ssid, sizeof(s_sta_ssid) - 1);
    s_sta_ssid[sizeof(s_sta_ssid) - 1] = 0;
    if (pass) {
        strncpy(s_sta_pass, pass, sizeof(s_sta_pass) - 1);
        s_sta_pass[sizeof(s_sta_pass) - 1] = 0;
    } else {
        s_sta_pass[0] = 0;
    }
    save_cfg();
    s_retry = 0;
    xEventGroupClearBits(s_wifi_eg, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);
    apply_mode();
    esp_wifi_disconnect();
    return esp_wifi_connect();
}

esp_err_t net_mgr_sta_disconnect(void) {
    return esp_wifi_disconnect();
}

esp_err_t net_mgr_sta_forget(void) {
    s_sta_ssid[0] = 0;
    s_sta_pass[0] = 0;
    save_cfg();
    esp_wifi_disconnect();
    apply_mode();
    return ESP_OK;
}

esp_err_t net_mgr_ap_set(const char *ssid, const char *pass, bool enable) {
    (void)enable; /* SoftAP always on for dual-access admin UI */
    if (ssid && ssid[0]) {
        if (strlen(ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
        strncpy(s_ap_ssid, ssid, sizeof(s_ap_ssid) - 1);
    }
    if (pass) {
        if (pass[0] && strlen(pass) < 8) return ESP_ERR_INVALID_ARG;
        strncpy(s_ap_pass, pass, sizeof(s_ap_pass) - 1);
    }
    s_ap_enable = true;
    save_cfg();
    apply_mode();
    return ESP_OK;
}

esp_err_t net_mgr_sntp_resync(void) {
    s_sntp_ok = false;
    sntp_start();
    return ESP_OK;
}

bool net_mgr_sntp_ok(void) { return s_sntp_ok; }
