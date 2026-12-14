#include "ble_ctrl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "nvs.h"
#include "sdkconfig.h"

#if CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

void ble_store_config_init(void);
#endif

static const char *TAG = "ble";
static const char *NVS_NS = "blecfg";

static bool s_want_on = false;
static bool s_want_adv = false;
static bool s_stack_up;
static char s_name[32] = "Fidokey";
static char s_addr[18] = "----";
static char s_display_status[4096] = "{\"fw\":\"0.7\",\"display\":\"connecting\"}";
static uint32_t s_display_approval_nonce;
static uint32_t s_display_rejection_nonce;

#if CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED

static uint8_t s_own_addr_type;
static uint16_t s_status_handle;
static uint16_t s_conns[BLE_CTRL_MAX_CONN];
static uint8_t s_conn_count;
static bool s_conn_enc[BLE_CTRL_MAX_CONN];
static char s_peer_addr[BLE_CTRL_MAX_CONN][18];
static char s_peer_name[BLE_CTRL_MAX_CONN][32];
static bool s_scanning;
static ble_scan_dev_t s_scan[BLE_CTRL_SCAN_MAX];
static int s_scan_count;
static uint32_t s_seq = 1;
static SemaphoreHandle_t s_mu;
static char s_recent[BLE_CTRL_BOND_MAX][18];
static int s_recent_count;
static char s_bond_cache[BLE_CTRL_BOND_MAX][18];
static int s_bond_cache_n;
static char s_auto_target[18];
static volatile bool s_need_auto_reconn;
static bool s_auto_scanning;
static TickType_t s_auto_next;
static int s_auto_backoff_ms;

static ble_pair_mode_t s_pair_mode;
static uint32_t s_pair_passkey;
static uint16_t s_pair_conn;
static uint8_t s_pair_action;
static char s_pair_addr[18];
static char s_pair_name[32];

static const ble_uuid128_t DISPLAY_SERVICE_UUID =
    BLE_UUID128_INIT(0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,0x01,0x00,0x40,0x6e);
static const ble_uuid128_t DISPLAY_STATUS_UUID =
    BLE_UUID128_INIT(0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,0x03,0x00,0x40,0x6e);

static int display_status_access(uint16_t conn_handle, uint16_t attr_handle,
                                 struct ble_gatt_access_ctxt *ctxt, void *arg);

static const struct ble_gatt_svc_def s_display_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &DISPLAY_SERVICE_UUID.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &DISPLAY_STATUS_UUID.u,
                .access_cb = display_status_access,
                .val_handle = &s_status_handle,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY |
                         BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN,
            },
            {0},
        },
    },
    {0},
};

static void bump_seq(void) {
    s_seq++;
    if (!s_seq) s_seq = 1;
}

static void lock(void) {
    if (s_mu) xSemaphoreTake(s_mu, portMAX_DELAY);
}

static void unlock(void) {
    if (s_mu) xSemaphoreGive(s_mu);
}

static void format_addr(char *out, size_t out_len, const ble_addr_t *addr) {
    if (!out || out_len < 18 || !addr) return;
    snprintf(out, out_len, "%02X:%02X:%02X:%02X:%02X:%02X",
             addr->val[5], addr->val[4], addr->val[3],
             addr->val[2], addr->val[1], addr->val[0]);
}

static int parse_addr(const char *text, ble_addr_t *out) {
    unsigned a[6];
    if (!text || !out) return -1;
    if (sscanf(text, "%02x:%02x:%02x:%02x:%02x:%02x",
               &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]) != 6)
        return -1;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 6; i++) out->val[i] = (uint8_t)a[5 - i];
    return 0;
}

static void copy_name(char *dst, size_t dst_len, const char *src, int src_len) {
    if (!dst || dst_len == 0) return;
    memset(dst, 0, dst_len);
    if (!src || src_len <= 0) return;
    size_t n = (size_t)src_len;
    if (n >= dst_len) n = dst_len - 1;
    memcpy(dst, src, n);
}

static void name_cache_set(const char *addr, const char *name) {
    if (!addr || !addr[0] || !name || !name[0]) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    /* 12 hex digits plus prefix; NVS key max is 15. */
    snprintf(key, sizeof(key), "n%c%c%c%c%c%c%c%c%c%c%c%c",
             addr[0], addr[1], addr[3], addr[4], addr[6], addr[7],
             addr[9], addr[10], addr[12], addr[13], addr[15], addr[16]);
    nvs_set_str(h, key, name);
    nvs_commit(h);
    nvs_close(h);
}

static void name_cache_get(const char *addr, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = 0;
    if (!addr || !addr[0]) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "n%c%c%c%c%c%c%c%c%c%c%c%c",
             addr[0], addr[1], addr[3], addr[4], addr[6], addr[7],
             addr[9], addr[10], addr[12], addr[13], addr[15], addr[16]);
    size_t n = out_len;
    (void)nvs_get_str(h, key, out, &n);
    nvs_close(h);
}

static void name_cache_forget(const char *addr) {
    if (!addr || !addr[0]) return;
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    char key[16];
    snprintf(key, sizeof(key), "n%c%c%c%c%c%c%c%c%c%c%c%c",
             addr[0], addr[1], addr[3], addr[4], addr[6], addr[7],
             addr[9], addr[10], addr[12], addr[13], addr[15], addr[16]);
    nvs_erase_key(h, key);
    nvs_commit(h);
    nvs_close(h);
}

static int conn_index(uint16_t handle) {
    for (int i = 0; i < s_conn_count; i++) {
        if (s_conns[i] == handle) return i;
    }
    return -1;
}

static void remember_recent(const char *addr);

static void remember_peer(uint16_t handle) {
    int idx = conn_index(handle);
    if (idx < 0) return;
    struct ble_gap_conn_desc desc;
    if (ble_gap_conn_find(handle, &desc) != 0) return;
    format_addr(s_peer_addr[idx], sizeof(s_peer_addr[idx]), &desc.peer_id_addr);
    if (!s_peer_name[idx][0]) name_cache_get(s_peer_addr[idx], s_peer_name[idx], sizeof(s_peer_name[idx]));
    remember_recent(s_peer_addr[idx]);
}

static void clear_pair_locked(void) {
    s_pair_mode = BLE_PAIR_NONE;
    s_pair_passkey = 0;
    s_pair_conn = BLE_HS_CONN_HANDLE_NONE;
    s_pair_action = 0;
    s_pair_addr[0] = 0;
    s_pair_name[0] = 0;
}

static void set_pair_from_conn(uint16_t handle, ble_pair_mode_t mode, uint32_t passkey, uint8_t action) {
    s_pair_mode = mode;
    s_pair_passkey = passkey;
    s_pair_conn = handle;
    s_pair_action = action;
    s_pair_addr[0] = 0;
    s_pair_name[0] = 0;
    struct ble_gap_conn_desc desc;
    if (ble_gap_conn_find(handle, &desc) == 0) {
        format_addr(s_pair_addr, sizeof(s_pair_addr), &desc.peer_id_addr);
        name_cache_get(s_pair_addr, s_pair_name, sizeof(s_pair_name));
        int idx = conn_index(handle);
        if (idx >= 0 && s_peer_name[idx][0])
            strncpy(s_pair_name, s_peer_name[idx], sizeof(s_pair_name) - 1);
    }
    bump_seq();
}

static int display_status_access(uint16_t conn_handle, uint16_t attr_handle,
                                 struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)conn_handle; (void)attr_handle; (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR)
        return BLE_ATT_ERR_UNLIKELY;
    lock();
    int rc = os_mbuf_append(ctxt->om, s_display_status, strlen(s_display_status));
    unlock();
    return rc;
}

static void load_recent(nvs_handle_t h);

static void load_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t n = sizeof(s_name);
    (void)nvs_get_str(h, "name", s_name, &n);
    uint8_t on = 0, adv = 0;
    (void)nvs_get_u8(h, "radio_on", &on);
    (void)nvs_get_u8(h, "radio_adv", &adv);
    s_want_on = on != 0;
    s_want_adv = adv != 0;
    load_recent(h);
    nvs_close(h);
}

static void save_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_str(h, "name", s_name);
    nvs_set_u8(h, "radio_on", s_want_on ? 1 : 0);
    nvs_set_u8(h, "radio_adv", s_want_adv ? 1 : 0);
    nvs_set_blob(h, "recent", s_recent, sizeof(s_recent));
    nvs_set_u8(h, "recent_n", (uint8_t)s_recent_count);
    nvs_commit(h);
    nvs_close(h);
}

static void load_recent(nvs_handle_t h) {
    memset(s_recent, 0, sizeof(s_recent));
    s_recent_count = 0;
    size_t n = sizeof(s_recent);
    (void)nvs_get_blob(h, "recent", s_recent, &n);
    uint8_t cnt = 0;
    if (nvs_get_u8(h, "recent_n", &cnt) == ESP_OK && cnt <= BLE_CTRL_BOND_MAX)
        s_recent_count = cnt;
    else {
        for (int i = 0; i < BLE_CTRL_BOND_MAX; i++) {
            if (s_recent[i][0]) s_recent_count = i + 1;
        }
    }
}

static void remember_recent(const char *addr) {
    if (!addr || !addr[0]) return;
    char tmp[BLE_CTRL_BOND_MAX][18];
    memset(tmp, 0, sizeof(tmp));
    strncpy(tmp[0], addr, 17);
    int n = 1;
    for (int i = 0; i < s_recent_count && n < BLE_CTRL_BOND_MAX; i++) {
        if (!s_recent[i][0]) continue;
        if (strcasecmp(s_recent[i], addr) == 0) continue;
        strncpy(tmp[n++], s_recent[i], 17);
    }
    memcpy(s_recent, tmp, sizeof(s_recent));
    s_recent_count = n;
    save_cfg();
}

static void forget_recent(const char *addr) {
    if (!addr || !addr[0]) return;
    int w = 0;
    for (int i = 0; i < s_recent_count; i++) {
        if (strcasecmp(s_recent[i], addr) == 0) continue;
        if (w != i) memcpy(s_recent[w], s_recent[i], sizeof(s_recent[w]));
        w++;
    }
    for (int i = w; i < BLE_CTRL_BOND_MAX; i++) s_recent[i][0] = 0;
    s_recent_count = w;
    save_cfg();
}

static bool addr_connected(const char *addr) {
    if (!addr || !addr[0]) return false;
    for (int i = 0; i < s_conn_count; i++) {
        if (strcasecmp(s_peer_addr[i], addr) == 0) return true;
    }
    return false;
}

static bool addr_is_known_bond(const char *addr) {
    if (!addr || !addr[0]) return false;
    for (int i = 0; i < s_bond_cache_n; i++) {
        if (strcasecmp(s_bond_cache[i], addr) == 0) return true;
    }
    for (int i = 0; i < s_recent_count; i++) {
        if (strcasecmp(s_recent[i], addr) == 0) return true;
    }
    return false;
}

static int recent_rank(const char *addr) {
    for (int i = 0; i < s_recent_count; i++) {
        if (strcasecmp(s_recent[i], addr) == 0) return i;
    }
    return BLE_CTRL_BOND_MAX;
}

static void consider_auto_target(const char *addr) {
    if (!s_need_auto_reconn || !addr || !addr[0]) return;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return;
    if (addr_connected(addr) || !addr_is_known_bond(addr)) return;
    if (!s_auto_target[0] || recent_rank(addr) < recent_rank(s_auto_target))
        strncpy(s_auto_target, addr, sizeof(s_auto_target) - 1);
}

static void request_auto_reconn(void) {
    if (!s_want_on) return;
    s_need_auto_reconn = true;
    s_auto_backoff_ms = 0;
    s_auto_next = 0;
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

static void maybe_restart_adv(void) {
    if (!s_want_adv || !s_stack_up) return;
    if (s_scanning) return;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return;
    if (ble_gap_adv_active()) return;
    start_advertise_cb();
}

static void add_scan_result(const struct ble_gap_event *event) {
    if (!event) return;
    char addr[18];
    format_addr(addr, sizeof(addr), &event->disc.addr);
    struct ble_hs_adv_fields fields;
    memset(&fields, 0, sizeof(fields));
    (void)ble_hs_adv_parse_fields(&fields, event->disc.data, event->disc.length_data);
    char name[32] = {0};
    if (fields.name && fields.name_len)
        copy_name(name, sizeof(name), (const char *)fields.name, fields.name_len);

    lock();
    int found = -1;
    for (int i = 0; i < s_scan_count; i++) {
        if (strcmp(s_scan[i].addr, addr) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        if (s_scan_count >= BLE_CTRL_SCAN_MAX) {
            /* Keep the strongest signals; drop this one if weaker than the weakest. */
            int weak = 0;
            for (int i = 1; i < s_scan_count; i++) {
                if (s_scan[i].rssi < s_scan[weak].rssi) weak = i;
            }
            if (event->disc.rssi <= s_scan[weak].rssi) {
                unlock();
                return;
            }
            found = weak;
        } else {
            found = s_scan_count++;
            memset(&s_scan[found], 0, sizeof(s_scan[found]));
            strncpy(s_scan[found].addr, addr, sizeof(s_scan[found].addr) - 1);
        }
    }
    s_scan[found].rssi = event->disc.rssi;
    s_scan[found].addr_type = event->disc.addr.type;
    if (name[0]) {
        strncpy(s_scan[found].name, name, sizeof(s_scan[found].name) - 1);
        name_cache_set(addr, name);
    }
    bump_seq();
    unlock();
    consider_auto_target(addr);
}

static uint8_t lookup_scan_addr_type(const char *addr, uint8_t fallback) {
    uint8_t type = fallback;
    lock();
    for (int i = 0; i < s_scan_count; i++) {
        if (strcmp(s_scan[i].addr, addr) == 0) {
            type = s_scan[i].addr_type;
            break;
        }
    }
    unlock();
    return type;
}

static int gap_event(struct ble_gap_event *event, void *arg) {
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            lock();
            if (s_conn_count < BLE_CTRL_MAX_CONN) {
                int i = s_conn_count++;
                s_conns[i] = event->connect.conn_handle;
                s_conn_enc[i] = false;
                s_peer_addr[i][0] = 0;
                s_peer_name[i][0] = 0;
            }
            bump_seq();
            unlock();
            remember_peer(event->connect.conn_handle);
            ESP_LOGI(TAG, "BLE connected (%u/%u)", s_conn_count, BLE_CTRL_MAX_CONN);
            s_auto_target[0] = 0;
            s_auto_backoff_ms = 0;
            s_auto_next = 0;
            if (s_conn_count >= BLE_CTRL_MAX_CONN) s_need_auto_reconn = false;
            (void)ble_gap_security_initiate(event->connect.conn_handle);
            maybe_restart_adv();
        } else {
            ESP_LOGW(TAG, "BLE connect failed status=%d", event->connect.status);
            maybe_restart_adv();
            lock();
            bump_seq();
            unlock();
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT: {
        uint16_t handle = event->disconnect.conn.conn_handle;
        lock();
        int idx = conn_index(handle);
        if (idx >= 0) {
            for (int i = idx; i < s_conn_count - 1; i++) {
                s_conns[i] = s_conns[i + 1];
                s_conn_enc[i] = s_conn_enc[i + 1];
                memcpy(s_peer_addr[i], s_peer_addr[i + 1], sizeof(s_peer_addr[i]));
                memcpy(s_peer_name[i], s_peer_name[i + 1], sizeof(s_peer_name[i]));
            }
            s_conn_count--;
        }
        if (s_pair_conn == handle) clear_pair_locked();
        bump_seq();
        unlock();
        ESP_LOGI(TAG, "BLE disconnected (%u left)", s_conn_count);
        if (s_conn_count == 0 && s_want_on) request_auto_reconn();
        maybe_restart_adv();
        break;
    }
    case BLE_GAP_EVENT_ADV_COMPLETE:
        maybe_restart_adv();
        break;
    case BLE_GAP_EVENT_DISC:
        add_scan_result(event);
        break;
    case BLE_GAP_EVENT_DISC_COMPLETE:
        lock();
        s_scanning = false;
        bump_seq();
        unlock();
        s_auto_scanning = false;
        ESP_LOGI(TAG, "BLE scan complete, %d device(s)", s_scan_count);
        maybe_restart_adv();
        break;
    case BLE_GAP_EVENT_ENC_CHANGE: {
        int idx = conn_index(event->enc_change.conn_handle);
        lock();
        if (idx >= 0) s_conn_enc[idx] = (event->enc_change.status == 0);
        if (s_pair_conn == event->enc_change.conn_handle) clear_pair_locked();
        bump_seq();
        unlock();
        if (event->enc_change.status == 0) {
            ESP_LOGI(TAG, "BLE link encrypted");
            remember_peer(event->enc_change.conn_handle);
        } else {
            ESP_LOGW(TAG, "BLE encryption failed status=%d", event->enc_change.status);
        }
        break;
    }
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) == 0)
            ble_store_util_delete_peer(&desc.peer_id_addr);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        struct ble_sm_io io = {0};
        io.action = event->passkey.params.action;
        if (event->passkey.params.action == BLE_SM_IOACT_DISP) {
            uint32_t pk;
            esp_fill_random(&pk, sizeof(pk));
            pk %= 1000000;
            io.passkey = pk;
            lock();
            set_pair_from_conn(event->passkey.conn_handle, BLE_PAIR_DISPLAY, pk, io.action);
            unlock();
            ESP_LOGI(TAG, "BLE passkey displayed for pairing");
            (void)ble_sm_inject_io(event->passkey.conn_handle, &io);
        } else if (event->passkey.params.action == BLE_SM_IOACT_NUMCMP) {
            lock();
            set_pair_from_conn(event->passkey.conn_handle, BLE_PAIR_CONFIRM,
                               event->passkey.params.numcmp, io.action);
            unlock();
            ESP_LOGI(TAG, "BLE numeric comparison waiting on display");
        } else if (event->passkey.params.action == BLE_SM_IOACT_INPUT) {
            lock();
            set_pair_from_conn(event->passkey.conn_handle, BLE_PAIR_ENTRY, 0, io.action);
            unlock();
            ESP_LOGI(TAG, "BLE passkey entry waiting on display");
        } else if (event->passkey.params.action == BLE_SM_IOACT_OOB) {
            /* OOB is not supported; fail the pairing. */
            memset(io.oob, 0, sizeof(io.oob));
            (void)ble_sm_inject_io(event->passkey.conn_handle, &io);
        }
        return 0;
    }
    default:
        break;
    }
    return 0;
}

static void start_advertise_cb(void) {
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return;
    if (s_scanning) return;
    struct ble_hs_adv_fields fields = {0};
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &DISPLAY_SERVICE_UUID;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;
    fields.name = (uint8_t *)s_name;
    fields.name_len = strlen(s_name);
    fields.name_is_complete = 1;
    ble_gap_adv_set_fields(&fields);

    struct ble_gap_adv_params adv = {0};
    adv.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv.disc_mode = BLE_GAP_DISC_MODE_GEN;
    int rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &adv, gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) ESP_LOGW(TAG, "adv start rc=%d", rc);
    else ESP_LOGI(TAG, "advertising as %s", s_name);
    lock();
    bump_seq();
    unlock();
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
    /* Advertise so a phone/central can find us; also scan for known
     * bonded peers that are themselves advertising (central role). */
    request_auto_reconn();
}

static void on_reset(int reason) {
    ESP_LOGW(TAG, "nimble reset reason=%d", reason);
    lock();
    s_conn_count = 0;
    s_scanning = false;
    clear_pair_locked();
    bump_seq();
    unlock();
}

static void nimble_host_task(void *param) {
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void configure_security(void) {
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_KEYBOARD_DISPLAY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
}

static void log_heap(const char *when) {
    ESP_LOGI(TAG, "heap %s: free=%u min=%u internal=%u",
             when,
             (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size(),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}

static esp_err_t stack_start(void) {
    if (s_stack_up) return ESP_OK;
    if (!s_mu) s_mu = xSemaphoreCreateMutex();
    esp_err_t e = nimble_port_init();
    if (e != ESP_OK) return e;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.gatts_register_cb = NULL;
    configure_security();
    ble_store_config_init();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_display_services);
    if (rc == 0) rc = ble_gatts_add_svcs(s_display_services);
    if (rc != 0) {
        ESP_LOGE(TAG, "display GATT registration failed rc=%d", rc);
        nimble_port_deinit();
        return ESP_FAIL;
    }
    lock();
    s_conn_count = 0;
    s_scanning = false;
    clear_pair_locked();
    unlock();
    nimble_port_freertos_init(nimble_host_task);
    s_stack_up = true;
    ESP_LOGI(TAG, "NimBLE started (max connections %d, bonds in NVS)", BLE_CTRL_MAX_CONN);
    log_heap("after NimBLE start");
    return ESP_OK;
}

static void disconnect_all(void) {
    uint16_t handles[BLE_CTRL_MAX_CONN];
    int n = 0;
    lock();
    n = s_conn_count;
    memcpy(handles, s_conns, sizeof(handles));
    unlock();
    for (int i = 0; i < n; i++) (void)ble_gap_terminate(handles[i], BLE_ERR_REM_USER_CONN_TERM);
}

static esp_err_t stack_stop(void) {
    if (!s_stack_up) return ESP_OK;
    if (ble_gap_disc_active()) ble_gap_disc_cancel();
    if (ble_gap_adv_active()) ble_gap_adv_stop();
    disconnect_all();
    int rc = nimble_port_stop();
    if (rc == 0) {
        nimble_port_deinit();
    }
    lock();
    s_stack_up = false;
    s_conn_count = 0;
    s_scanning = false;
    clear_pair_locked();
    bump_seq();
    unlock();
    /* s_stack_up was also set under lock; keep a local copy consistent. */
    s_stack_up = false;
    ESP_LOGI(TAG, "NimBLE stopped");
    log_heap("after NimBLE stop");
    return ESP_OK;
}

esp_err_t ble_ctrl_init(void) {
    if (!s_mu) s_mu = xSemaphoreCreateMutex();
    load_cfg();
    uint8_t mac[6];
    if (esp_read_mac(mac, ESP_MAC_BT) == ESP_OK) {
        snprintf(s_addr, sizeof(s_addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    if (!s_want_on) {
        ESP_LOGI(TAG, "BLE off until enabled from the display or web admin");
        return ESP_OK;
    }
    return stack_start();
}

esp_err_t ble_ctrl_enable(bool on) {
    s_want_on = on;
    if (!on) {
        s_want_adv = false;
        s_need_auto_reconn = false;
        s_auto_target[0] = 0;
        s_auto_scanning = false;
    }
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
        lock();
        bump_seq();
        unlock();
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
    lock();
    out->enabled = s_stack_up;
    out->scanning = s_stack_up && s_scanning;
    out->connected = s_conn_count > 0;
    out->conn_count = s_conn_count;
    for (int i = 0; i < s_conn_count && i < BLE_CTRL_MAX_CONN; i++) {
        strncpy(out->peers[i].addr, s_peer_addr[i], sizeof(out->peers[i].addr) - 1);
        strncpy(out->peers[i].name, s_peer_name[i], sizeof(out->peers[i].name) - 1);
    }
    out->pair_mode = s_pair_mode;
    out->passkey = s_pair_passkey;
    strncpy(out->pair_addr, s_pair_addr, sizeof(out->pair_addr) - 1);
    strncpy(out->pair_name, s_pair_name, sizeof(out->pair_name) - 1);
    out->seq = s_seq;
    unlock();
    out->advertising = s_stack_up && ble_gap_adv_active();
    strncpy(out->name, s_name, sizeof(out->name) - 1);
    strncpy(out->addr, s_addr, sizeof(out->addr) - 1);
}

esp_err_t ble_ctrl_set_display_status(const char *json) {
    if (!json) return ESP_ERR_INVALID_ARG;
    size_t len = strlen(json);
    if (len >= sizeof(s_display_status)) return ESP_ERR_INVALID_SIZE;
    lock();
    memcpy(s_display_status, json, len + 1);
    unlock();
    if (!s_stack_up) return ESP_OK;
    uint16_t handles[BLE_CTRL_MAX_CONN];
    bool enc[BLE_CTRL_MAX_CONN];
    int n = 0;
    lock();
    n = s_conn_count;
    memcpy(handles, s_conns, sizeof(handles));
    memcpy(enc, s_conn_enc, sizeof(enc));
    unlock();
    for (int i = 0; i < n; i++) {
        if (!enc[i]) continue;
        lock();
        struct os_mbuf *om = ble_hs_mbuf_from_flat(s_display_status, strlen(s_display_status));
        unlock();
        if (!om) break;
        int rc = ble_gatts_notify_custom(handles[i], s_status_handle, om);
        if (rc != 0) {
            ESP_LOGD(TAG, "status notify rc=%d (MTU may be too small)", rc);
        }
    }
    return ESP_OK;
}

bool ble_ctrl_take_display_approval(uint32_t *nonce) {
    uint32_t n = __atomic_exchange_n(&s_display_approval_nonce, 0, __ATOMIC_ACQ_REL);
    if (nonce) *nonce = n;
    return n != 0;
}

bool ble_ctrl_take_display_rejection(uint32_t *nonce) {
    uint32_t n = __atomic_exchange_n(&s_display_rejection_nonce, 0, __ATOMIC_ACQ_REL);
    if (nonce) *nonce = n;
    return n != 0;
}

esp_err_t ble_ctrl_scan(void) {
    if (!s_stack_up) return ESP_ERR_INVALID_STATE;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return ESP_ERR_NO_MEM;
    if (ble_gap_disc_active()) ble_gap_disc_cancel();
    if (ble_gap_adv_active()) ble_gap_adv_stop();
    lock();
    memset(s_scan, 0, sizeof(s_scan));
    s_scan_count = 0;
    s_scanning = true;
    bump_seq();
    unlock();
    struct ble_gap_disc_params params = {0};
    params.itvl = 0x00A0;
    params.window = 0x0060;
    params.filter_duplicates = 1;
    params.passive = 0;
    int rc = ble_gap_disc(s_own_addr_type, 5000, &params, gap_event, NULL);
    if (rc != 0) {
        lock();
        s_scanning = false;
        bump_seq();
        unlock();
        ESP_LOGW(TAG, "scan start rc=%d", rc);
        maybe_restart_adv();
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "BLE scan started");
    return ESP_OK;
}

void ble_ctrl_get_scan(ble_scan_dev_t *out, int max, int *count) {
    if (count) *count = 0;
    if (!out || max <= 0) return;
    lock();
    int n = s_scan_count;
    if (n > max) n = max;
    if (n > 0) memcpy(out, s_scan, (size_t)n * sizeof(ble_scan_dev_t));
    if (count) *count = n;
    unlock();
}

void ble_ctrl_get_bonds(ble_named_dev_t *out, int max, int *count) {
    if (count) *count = 0;
    if (!out || max <= 0) return;
    /* Store APIs take the NimBLE host lock; do not call them with the stack off. */
    if (!s_stack_up) return;
    ble_addr_t addrs[BLE_CTRL_BOND_MAX];
    int n = 0;
    int rc = ble_store_util_bonded_peers(addrs, &n, BLE_CTRL_BOND_MAX);
    if (rc != 0 || n <= 0) return;
    if (n > max) n = max;
    ble_named_dev_t tmp[BLE_CTRL_BOND_MAX];
    memset(tmp, 0, sizeof(tmp));
    for (int i = 0; i < n; i++) {
        format_addr(tmp[i].addr, sizeof(tmp[i].addr), &addrs[i]);
        name_cache_get(tmp[i].addr, tmp[i].name, sizeof(tmp[i].name));
        tmp[i].connected = addr_connected(tmp[i].addr) ? 1 : 0;
    }
    /* Most-recently-connected first. */
    for (int a = 0; a < n; a++) {
        for (int b = a + 1; b < n; b++) {
            if (recent_rank(tmp[b].addr) < recent_rank(tmp[a].addr)) {
                ble_named_dev_t t = tmp[a];
                tmp[a] = tmp[b];
                tmp[b] = t;
            }
        }
    }
    memcpy(out, tmp, (size_t)n * sizeof(ble_named_dev_t));
    if (count) *count = n;
}

esp_err_t ble_ctrl_connect_addr(const char *addr) {
    if (!addr || !addr[0]) return ESP_ERR_INVALID_ARG;
    if (!s_stack_up) return ESP_ERR_INVALID_STATE;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return ESP_ERR_NO_MEM;
    ble_addr_t peer;
    if (parse_addr(addr, &peer) != 0) return ESP_ERR_INVALID_ARG;
    peer.type = lookup_scan_addr_type(addr, BLE_ADDR_PUBLIC);
    if (ble_gap_disc_active()) ble_gap_disc_cancel();
    if (ble_gap_adv_active()) ble_gap_adv_stop();
    lock();
    s_scanning = false;
    bump_seq();
    unlock();
    int rc = ble_gap_connect(s_own_addr_type, &peer, 30000, NULL, gap_event, NULL);
    if (rc != 0) {
        ESP_LOGW(TAG, "connect rc=%d", rc);
        maybe_restart_adv();
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "BLE connecting to %s", addr);
    return ESP_OK;
}

esp_err_t ble_ctrl_disconnect_addr(const char *addr) {
    if (!s_stack_up) return ESP_ERR_INVALID_STATE;
    uint16_t handles[BLE_CTRL_MAX_CONN];
    int n = 0;
    lock();
    if (!addr || !addr[0]) {
        n = s_conn_count;
        memcpy(handles, s_conns, sizeof(handles));
    } else {
        for (int i = 0; i < s_conn_count; i++) {
            if (strcasecmp(s_peer_addr[i], addr) == 0)
                handles[n++] = s_conns[i];
        }
    }
    unlock();
    if (n == 0) return ESP_ERR_NOT_FOUND;
    for (int i = 0; i < n; i++)
        (void)ble_gap_terminate(handles[i], BLE_ERR_REM_USER_CONN_TERM);
    return ESP_OK;
}

esp_err_t ble_ctrl_forget(const char *addr) {
    if (!addr || !addr[0]) return ESP_ERR_INVALID_ARG;
    if (!s_stack_up) return ESP_ERR_INVALID_STATE;
    ble_addr_t peer;
    if (parse_addr(addr, &peer) != 0) return ESP_ERR_INVALID_ARG;
    (void)ble_ctrl_disconnect_addr(addr);
    /* Public vs random: try the type we last saw, then the other. */
    peer.type = lookup_scan_addr_type(addr, BLE_ADDR_PUBLIC);
    int rc = ble_gap_unpair(&peer);
    if (rc != 0) {
        peer.type = (peer.type == BLE_ADDR_PUBLIC) ? BLE_ADDR_RANDOM : BLE_ADDR_PUBLIC;
        rc = ble_gap_unpair(&peer);
    }
    if (rc != 0) {
        /* Fall back to both identity types via store delete. */
        ble_store_util_delete_peer(&peer);
        peer.type = (peer.type == BLE_ADDR_PUBLIC) ? BLE_ADDR_RANDOM : BLE_ADDR_PUBLIC;
        ble_store_util_delete_peer(&peer);
    }
    name_cache_forget(addr);
    forget_recent(addr);
    if (strcasecmp(s_auto_target, addr) == 0) s_auto_target[0] = 0;
    lock();
    bump_seq();
    unlock();
    ESP_LOGI(TAG, "forgot bonded device");
    return ESP_OK;
}

esp_err_t ble_ctrl_pair_reply(bool accept) {
    uint16_t conn;
    uint8_t action;
    ble_pair_mode_t mode;
    lock();
    conn = s_pair_conn;
    action = s_pair_action;
    mode = s_pair_mode;
    if (mode == BLE_PAIR_NONE || conn == BLE_HS_CONN_HANDLE_NONE) {
        unlock();
        return ESP_ERR_INVALID_STATE;
    }
    if (mode == BLE_PAIR_DISPLAY) {
        /* Passkey already injected; cancel means drop the link. */
        clear_pair_locked();
        bump_seq();
        unlock();
        if (!accept) (void)ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
        return ESP_OK;
    }
    if (mode != BLE_PAIR_CONFIRM && !accept) {
        /* Reject an entry prompt by terminating. */
        clear_pair_locked();
        bump_seq();
        unlock();
        (void)ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
        return ESP_OK;
    }
    if (mode != BLE_PAIR_CONFIRM) {
        unlock();
        return ESP_ERR_INVALID_STATE;
    }
    clear_pair_locked();
    bump_seq();
    unlock();
    struct ble_sm_io io = {0};
    io.action = action ? action : BLE_SM_IOACT_NUMCMP;
    io.numcmp_accept = accept ? 1 : 0;
    int rc = ble_sm_inject_io(conn, &io);
    if (rc != 0) {
        ESP_LOGW(TAG, "pair reply rc=%d", rc);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t ble_ctrl_pair_passkey(uint32_t passkey) {
    if (passkey > 999999) return ESP_ERR_INVALID_ARG;
    uint16_t conn;
    uint8_t action;
    lock();
    if (s_pair_mode != BLE_PAIR_ENTRY || s_pair_conn == BLE_HS_CONN_HANDLE_NONE) {
        unlock();
        return ESP_ERR_INVALID_STATE;
    }
    conn = s_pair_conn;
    action = s_pair_action;
    clear_pair_locked();
    bump_seq();
    unlock();
    struct ble_sm_io io = {0};
    io.action = action ? action : BLE_SM_IOACT_INPUT;
    io.passkey = passkey;
    int rc = ble_sm_inject_io(conn, &io);
    if (rc != 0) {
        ESP_LOGW(TAG, "passkey inject rc=%d", rc);
        return ESP_FAIL;
    }
    return ESP_OK;
}

void ble_ctrl_poll(void) {
    if (!s_stack_up || !s_want_on || !s_need_auto_reconn) return;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) {
        s_need_auto_reconn = false;
        return;
    }
    if (s_scanning || s_auto_scanning || ble_gap_disc_active()) return;
    if (ble_gap_conn_active()) return;

    TickType_t now = xTaskGetTickCount();

    if (s_auto_target[0]) {
        char target[18];
        memset(target, 0, sizeof(target));
        strncpy(target, s_auto_target, sizeof(target) - 1);
        s_auto_target[0] = 0;
        if (!addr_connected(target)) {
            ESP_LOGI(TAG, "BLE auto-reconnect to a known bond");
            if (ble_ctrl_connect_addr(target) != ESP_OK) {
                if (s_auto_backoff_ms < 3000) s_auto_backoff_ms = 3000;
                else s_auto_backoff_ms = s_auto_backoff_ms * 2;
                if (s_auto_backoff_ms > 30000) s_auto_backoff_ms = 30000;
                s_auto_next = now + pdMS_TO_TICKS(s_auto_backoff_ms);
            } else {
                s_auto_backoff_ms = 0;
                s_auto_next = 0;
            }
        }
        return;
    }

    if (s_auto_next && (int32_t)(now - s_auto_next) < 0) return;

    ble_addr_t addrs[BLE_CTRL_BOND_MAX];
    int n = 0;
    s_bond_cache_n = 0;
    if (ble_store_util_bonded_peers(addrs, &n, BLE_CTRL_BOND_MAX) == 0) {
        for (int i = 0; i < n && i < BLE_CTRL_BOND_MAX; i++) {
            format_addr(s_bond_cache[s_bond_cache_n], sizeof(s_bond_cache[0]), &addrs[i]);
            if (s_bond_cache[s_bond_cache_n][0]) s_bond_cache_n++;
        }
    }
    if (s_bond_cache_n == 0 && s_recent_count == 0) return;

    if (ble_gap_adv_active()) ble_gap_adv_stop();
    lock();
    s_auto_scanning = true;
    s_scanning = true;
    bump_seq();
    unlock();
    struct ble_gap_disc_params params = {0};
    params.itvl = 0x00A0;
    params.window = 0x0060;
    params.filter_duplicates = 1;
    params.passive = 1;
    int rc = ble_gap_disc(s_own_addr_type, 3000, &params, gap_event, NULL);
    if (rc != 0) {
        lock();
        s_auto_scanning = false;
        s_scanning = false;
        bump_seq();
        unlock();
        maybe_restart_adv();
        if (s_auto_backoff_ms < 3000) s_auto_backoff_ms = 3000;
        else s_auto_backoff_ms = s_auto_backoff_ms * 2;
        if (s_auto_backoff_ms > 30000) s_auto_backoff_ms = 30000;
        s_auto_next = now + pdMS_TO_TICKS(s_auto_backoff_ms);
        return;
    }
    ESP_LOGI(TAG, "BLE auto-reconnect scan");
    if (s_auto_backoff_ms < 3000) s_auto_backoff_ms = 3000;
    else s_auto_backoff_ms = s_auto_backoff_ms * 2;
    if (s_auto_backoff_ms > 30000) s_auto_backoff_ms = 30000;
    s_auto_next = now + pdMS_TO_TICKS(s_auto_backoff_ms);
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
esp_err_t ble_ctrl_set_display_status(const char *json) {
    (void)json;
    return ESP_ERR_NOT_SUPPORTED;
}
bool ble_ctrl_take_display_approval(uint32_t *nonce) {
    if (nonce) *nonce = 0;
    return false;
}
bool ble_ctrl_take_display_rejection(uint32_t *nonce) {
    if (nonce) *nonce = 0;
    return false;
}
esp_err_t ble_ctrl_scan(void) { return ESP_ERR_NOT_SUPPORTED; }
void ble_ctrl_get_scan(ble_scan_dev_t *out, int max, int *count) {
    (void)out; (void)max;
    if (count) *count = 0;
}
void ble_ctrl_get_bonds(ble_named_dev_t *out, int max, int *count) {
    (void)out; (void)max;
    if (count) *count = 0;
}
esp_err_t ble_ctrl_connect_addr(const char *addr) {
    (void)addr;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_disconnect_addr(const char *addr) {
    (void)addr;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_forget(const char *addr) {
    (void)addr;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_pair_reply(bool accept) {
    (void)accept;
    return ESP_ERR_NOT_SUPPORTED;
}
esp_err_t ble_ctrl_pair_passkey(uint32_t passkey) {
    (void)passkey;
    return ESP_ERR_NOT_SUPPORTED;
}
void ble_ctrl_poll(void) {}

#endif
