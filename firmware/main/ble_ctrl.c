#include "ble_ctrl.h"

#include <string.h>
#include <stdio.h>

#include "esp_log.h"
#include "esp_mac.h"
#include "nvs.h"
#include "sdkconfig.h"

#if CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#endif

static const char *TAG = "ble";
static const char *NVS_NS = "blecfg";

static bool s_want_on;
static bool s_want_adv;
static bool s_stack_up;
static bool s_connected;
static char s_name[32] = "Fidokey";
static char s_addr[18] = "----";

#if CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED

static uint8_t s_own_addr_type;
static uint16_t s_conn_handle = BLE_HS_CONN_HANDLE_NONE;

static void load_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t n = sizeof(s_name);
    (void)nvs_get_str(h, "name", s_name, &n);
    uint8_t on = 0, adv = 0;
    (void)nvs_get_u8(h, "on", &on);
    (void)nvs_get_u8(h, "adv", &adv);
    s_want_on = on != 0;
    s_want_adv = adv != 0;
    nvs_close(h);
}

static void save_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_str(h, "name", s_name);
    nvs_set_u8(h, "on", s_want_on ? 1 : 0);
    nvs_set_u8(h, "adv", s_want_adv ? 1 : 0);
    nvs_commit(h);
    nvs_close(h);
}

static void update_addr_str(void) {
    uint8_t addr_val[6] = {0};
    int rc = ble_hs_id_copy_addr(s_own_addr_type, addr_val, NULL);
    if (rc == 0) {
        snprintf(s_addr, sizeof(s_addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                 addr_val[5], addr_val[4], addr_val[3], addr_val[2], addr_val[1], addr_val[0]);
    }
}

static void start_advertise_cb(void);

static int gap_event(struct ble_gap_event *event, void *arg) {
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            s_connected = true;
            s_conn_handle = event->connect.conn_handle;
            ESP_LOGI(TAG, "BLE connected");
        } else if (s_want_adv) {
            start_advertise_cb();
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        s_connected = false;
        s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        ESP_LOGI(TAG, "BLE disconnected");
        if (s_want_adv) start_advertise_cb();
        break;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        if (s_want_adv) start_advertise_cb();
        break;
    default:
        break;
    }
    return 0;
}

static void start_advertise_cb(void) {
    struct ble_hs_adv_fields fields = {0};
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.name = (uint8_t *)s_name;
    fields.name_len = strlen(s_name);
    fields.name_is_complete = 1;
    ble_gap_adv_set_fields(&fields);

    struct ble_gap_adv_params adv = {0};
    adv.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv.disc_mode = BLE_GAP_DISC_MODE_GEN;
    int rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &adv, gap_event, NULL);
    if (rc != 0) ESP_LOGW(TAG, "adv start rc=%d", rc);
    else ESP_LOGI(TAG, "advertising as %s", s_name);
}

static void on_sync(void) {
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "ensure addr rc=%d", rc);
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "infer addr rc=%d", rc);
        return;
    }
    update_addr_str();
    ble_svc_gap_device_name_set(s_name);
    if (s_want_adv) start_advertise_cb();
}

static void on_reset(int reason) {
    ESP_LOGW(TAG, "nimble reset reason=%d", reason);
}

static void nimble_host_task(void *param) {
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static esp_err_t stack_start(void) {
    if (s_stack_up) return ESP_OK;
    esp_err_t e = nimble_port_init();
    if (e != ESP_OK) return e;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.gatts_register_cb = NULL;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    nimble_port_freertos_init(nimble_host_task);
    s_stack_up = true;
    ESP_LOGI(TAG, "NimBLE started");
    return ESP_OK;
}

static esp_err_t stack_stop(void) {
    if (!s_stack_up) return ESP_OK;
    if (ble_gap_adv_active()) ble_gap_adv_stop();
    int rc = nimble_port_stop();
    if (rc == 0) {
        nimble_port_deinit();
    }
    s_stack_up = false;
    s_connected = false;
    ESP_LOGI(TAG, "NimBLE stopped");
    return ESP_OK;
}

esp_err_t ble_ctrl_init(void) {
    load_cfg();
    uint8_t mac[6];
    if (esp_read_mac(mac, ESP_MAC_BT) == ESP_OK) {
        snprintf(s_addr, sizeof(s_addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    if (s_want_on) return stack_start();
    ESP_LOGI(TAG, "BLE off (enable from web UI)");
    return ESP_OK;
}

esp_err_t ble_ctrl_enable(bool on) {
    s_want_on = on;
    if (!on) s_want_adv = false;
    save_cfg();
    if (on) return stack_start();
    return stack_stop();
}

esp_err_t ble_ctrl_advertise(bool on) {
    if (on && !s_want_on) {
        esp_err_t e = ble_ctrl_enable(true);
        if (e != ESP_OK) return e;
    }
    s_want_adv = on;
    save_cfg();
    if (!s_stack_up) return ESP_ERR_INVALID_STATE;
    if (on) {
        start_advertise_cb();
    } else if (ble_gap_adv_active()) {
        ble_gap_adv_stop();
    }
    return ESP_OK;
}

esp_err_t ble_ctrl_set_name(const char *name) {
    if (!name || !name[0] || strlen(name) > 28) return ESP_ERR_INVALID_ARG;
    strncpy(s_name, name, sizeof(s_name) - 1);
    s_name[sizeof(s_name) - 1] = 0;
    save_cfg();
    if (s_stack_up) {
        ble_svc_gap_device_name_set(s_name);
        if (s_want_adv) {
            if (ble_gap_adv_active()) ble_gap_adv_stop();
            start_advertise_cb();
        }
    }
    return ESP_OK;
}

void ble_ctrl_get_status(ble_status_t *out) {
    memset(out, 0, sizeof(*out));
    out->enabled = s_stack_up;
    out->advertising = s_stack_up && s_want_adv;
    out->connected = s_connected;
    strncpy(out->name, s_name, sizeof(out->name) - 1);
    strncpy(out->addr, s_addr, sizeof(out->addr) - 1);
}

#else /* BT disabled in sdkconfig */

esp_err_t ble_ctrl_init(void) {
    ESP_LOGW(TAG, "Bluetooth compiled out");
    return ESP_OK;
}
esp_err_t ble_ctrl_enable(bool on) {
    (void)on;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_advertise(bool on) {
    (void)on;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_set_name(const char *name) {
    (void)name;
    return ESP_ERR_NOT_SUPPORTED;
}
void ble_ctrl_get_status(ble_status_t *out) {
    memset(out, 0, sizeof(*out));
    strncpy(out->name, "disabled", sizeof(out->name) - 1);
    strncpy(out->addr, "n/a", sizeof(out->addr) - 1);
}

#endif
