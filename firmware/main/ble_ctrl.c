#include "esp_attr.h"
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
#include "ctapble.h"
#include "ble_hid.h"
#include "uart_link.h"
#include "esp_timer.h"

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
/* SUR-61 adv: advertising is started only through start_advertise_cb(), never
 * while it is already running, with failure backoff and a slow interval after
 * the first ADV_FAST_MS of each advertising episode. */
#define ADV_FAST_MS 60000
#define ADV_FAST_ITVL_MIN 80    /* 50 ms  (0.625 ms units) */
#define ADV_FAST_ITVL_MAX 160   /* 100 ms */
#define ADV_SLOW_ITVL_MIN 800   /* 500 ms */
#define ADV_SLOW_ITVL_MAX 1000  /* 625 ms */
static int64_t s_adv_fast_until_us;
static int64_t s_adv_retry_at_us;
static uint32_t s_adv_backoff_ms;
static int s_adv_fail_rc;
static bool s_adv_slow;
static void adv_episode_reset(void) {
    s_adv_fast_until_us = esp_timer_get_time() + (int64_t)ADV_FAST_MS * 1000;
    s_adv_retry_at_us = 0;
    s_adv_backoff_ms = 0;
}
static char s_name[32] = "Fidokey";
static char s_addr[18] = "----";
static uint32_t s_display_approval_nonce;
static uint32_t s_display_rejection_nonce;

#if CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED

static uint8_t s_own_addr_type;
/* SUR-61 stale-peer detector: a central that still holds an old bond (we no
 * longer have its keys) reconnects every ~1.5 s and drops before encryption.
 * Track it so we can warn once and stop counting it as a real link. */
static char s_stale_addr[18];
static uint8_t s_stale_hits;
static int64_t s_stale_first_us;
static bool s_stale_warned;
static uint16_t s_conns[BLE_CTRL_MAX_CONN];
static uint8_t s_conn_count;
static bool s_conn_enc[BLE_CTRL_MAX_CONN];
static char s_peer_addr[BLE_CTRL_MAX_CONN][18];
static char s_peer_name[BLE_CTRL_MAX_CONN][32];
static bool s_scanning;
/* Nearby-device scan list (names/addresses only, no secrets): PSRAM. */
EXT_RAM_BSS_ATTR static ble_scan_dev_t s_scan[BLE_CTRL_SCAN_MAX];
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
/* SUR-61 bond safety: a bond is only evicted (store full) while the user is
 * pairing on the display, and REPEAT_PAIRING keeps a copy of our old bond and
 * restores it if the new pairing does not complete. */
#define BLE_PAIR_CONSENT_US (90LL * 1000000LL)
static int64_t s_pair_consent_until_us;
static struct {
    bool valid;
    uint16_t conn;
    bool have_our, have_peer;
    struct ble_store_value_sec our, peer;
} s_rp_backup;
static void pair_consent_touch(void) {
    s_pair_consent_until_us = esp_timer_get_time() + BLE_PAIR_CONSENT_US;
}
static bool pairing_mode_active(void) {
    return s_pair_mode != BLE_PAIR_NONE || esp_timer_get_time() < s_pair_consent_until_us;
}
static void rp_backup_restore(uint16_t conn, const char *why) {
    if (!s_rp_backup.valid || s_rp_backup.conn != conn) return;
    int rc1 = s_rp_backup.have_our ? ble_store_write_our_sec(&s_rp_backup.our) : 0;
    int rc2 = s_rp_backup.have_peer ? ble_store_write_peer_sec(&s_rp_backup.peer) : 0;
    ESP_LOGW("ble_ctrl", "re-pair did not complete (%s): old bond restored rc=%d/%d", why, rc1, rc2);
    memset(&s_rp_backup, 0, sizeof(s_rp_backup));
}
static void rp_backup_drop(uint16_t conn) {
    if (s_rp_backup.valid && s_rp_backup.conn == conn) memset(&s_rp_backup, 0, sizeof(s_rp_backup));
}

/* FIDO authenticator service (CTAP 2.x 11.4.4). All FIDO characteristics need
 * an encrypted AND authenticated (MITM-protected, bonded) link, so a phone or
 * PC can only use the key after a pairing that was confirmed on the display. */
static const ble_uuid16_t FIDO_SERVICE_UUID = BLE_UUID16_INIT(0xFFFD);
/* F1D0FFF1..4-DEAA-ECEE-B42F-C9BA7ED623BB (little-endian byte order) */
static const ble_uuid128_t FIDO_CONTROL_POINT_UUID =
    BLE_UUID128_INIT(0xbb,0x23,0xd6,0x7e,0xba,0xc9,0x2f,0xb4,0xee,0xec,0xaa,0xde,0xf1,0xff,0xd0,0xf1);
static const ble_uuid128_t FIDO_STATUS_UUID =
    BLE_UUID128_INIT(0xbb,0x23,0xd6,0x7e,0xba,0xc9,0x2f,0xb4,0xee,0xec,0xaa,0xde,0xf2,0xff,0xd0,0xf1);
static const ble_uuid128_t FIDO_CP_LENGTH_UUID =
    BLE_UUID128_INIT(0xbb,0x23,0xd6,0x7e,0xba,0xc9,0x2f,0xb4,0xee,0xec,0xaa,0xde,0xf3,0xff,0xd0,0xf1);
static const ble_uuid128_t FIDO_REVISION_BITS_UUID =
    BLE_UUID128_INIT(0xbb,0x23,0xd6,0x7e,0xba,0xc9,0x2f,0xb4,0xee,0xec,0xaa,0xde,0xf4,0xff,0xd0,0xf1);
#define FIDO_REV_FIDO2 0x20   /* only CTAP2 is offered (no U2F over BLE) */
/* GAP appearance: 0x03C0 = Generic HID. Change here if a client dislikes it. */
#define BLE_FIDO_APPEARANCE 0x03C0
static uint16_t s_fido_status_handle;
static uint8_t s_fido_rev_selected = FIDO_REV_FIDO2;

static int fido_access(uint16_t conn_handle, uint16_t attr_handle,
                       struct ble_gatt_access_ctxt *ctxt, void *arg);

static const struct ble_gatt_svc_def s_display_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &FIDO_SERVICE_UUID.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &FIDO_CONTROL_POINT_UUID.u,
                .access_cb = fido_access,
                .arg = (void *)1,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN,
            },
            {
                .uuid = &FIDO_STATUS_UUID.u,
                .access_cb = fido_access,
                .arg = (void *)2,
                .val_handle = &s_fido_status_handle,
                .flags = BLE_GATT_CHR_F_NOTIFY,
            },
            {
                .uuid = &FIDO_CP_LENGTH_UUID.u,
                .access_cb = fido_access,
                .arg = (void *)3,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN,
            },
            {
                .uuid = &FIDO_REVISION_BITS_UUID.u,
                .access_cb = fido_access,
                .arg = (void *)4,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE |
                         BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN |
                         BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN,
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

static bool conn_secure(uint16_t conn_handle) {
    struct ble_gap_conn_desc desc;
    return ble_gap_conn_find(conn_handle, &desc) == 0 &&
           desc.sec_state.encrypted && desc.sec_state.authenticated && desc.sec_state.bonded;
}

size_t ble_ctrl_fido_frag_len(uint16_t conn) {
    uint16_t mtu = ble_att_mtu(conn);
    size_t n = mtu > 3 ? (size_t)(mtu - 3) : 20;
    if (n < 20) n = 20;
    if (n > CTAPBLE_MAX_FRAG) n = CTAPBLE_MAX_FRAG;
    return n;
}

static int fido_access(uint16_t conn_handle, uint16_t attr_handle,
                       struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)attr_handle;
    const int which = (int)(intptr_t)arg;
    /* NimBLE already enforces ENC/AUTHEN flags; double-check bonding too. */
    if (!conn_secure(conn_handle)) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    switch (which) {
    case 1: { /* fidoControlPoint: one request fragment */
        if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) return BLE_ATT_ERR_UNLIKELY;
        uint8_t buf[CTAPBLE_MAX_FRAG];
        uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
        if (len == 0 || len > ble_ctrl_fido_frag_len(conn_handle)) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        uint16_t got = 0;
        if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &got) != 0 || got != len)
            return BLE_ATT_ERR_UNLIKELY;
        bool ok = ctapble_rx_fragment(conn_handle, buf, got);
        memset(buf, 0, sizeof(buf));
        return ok ? 0 : BLE_ATT_ERR_PREPARE_QUEUE_FULL;
    }
    case 2: /* fidoStatus is notify-only */
        return BLE_ATT_ERR_READ_NOT_PERMITTED;
    case 3: { /* fidoControlPointLength, 2 bytes big-endian */
        if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) return BLE_ATT_ERR_UNLIKELY;
        size_t n = ble_ctrl_fido_frag_len(conn_handle);
        uint8_t v[2] = {(uint8_t)(n >> 8), (uint8_t)n};
        return os_mbuf_append(ctxt->om, v, sizeof(v)) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    case 4: { /* fidoServiceRevisionBitfield */
        if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
            uint8_t v = FIDO_REV_FIDO2;
            return os_mbuf_append(ctxt->om, &v, 1) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
            uint8_t v = 0;
            uint16_t got = 0;
            if (OS_MBUF_PKTLEN(ctxt->om) != 1 ||
                ble_hs_mbuf_to_flat(ctxt->om, &v, 1, &got) != 0 || got != 1)
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (v != FIDO_REV_FIDO2) return BLE_ATT_ERR_UNLIKELY; /* only FIDO2 */
            s_fido_rev_selected = v;
            return 0;
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    default:
        return BLE_ATT_ERR_UNLIKELY;
    }
}

int ble_ctrl_fido_notify(uint16_t conn, const uint8_t *data, size_t len) {
    if (!s_stack_up || !data || !len || !conn_secure(conn)) return -1;
    /* msys buffers can be briefly exhausted while a multi-fragment reply is
     * queued; retry a few times instead of dropping a fragment. */
    for (int attempt = 0; attempt < 50; attempt++) {
        struct os_mbuf *om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
        if (om) {
            int rc = ble_gatts_notify_custom(conn, s_fido_status_handle, om);
            if (rc == 0) return 0;
            if (rc != BLE_HS_ENOMEM) {
                ESP_LOGW(TAG, "FIDO notify rc=%d", rc);
                return rc;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    ESP_LOGW(TAG, "FIDO notify: out of buffers");
    return BLE_HS_ENOMEM;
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

/* Auto-reconnect (background scan + central connect to bonded peers) is
 * DISABLED: it stopped advertising for scans/connect attempts and could
 * interrupt a pairing in progress. Phones/PCs reconnect to the key themselves.
 * Manual scan/connect from the display still works. */
static void request_auto_reconn(void) {
    s_need_auto_reconn = false;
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
        {
            /* SUR-61: log the reason, and spot a peer that never gets encrypted. */
            char a[18];
            format_addr(a, sizeof(a), &event->disconnect.conn.peer_id_addr);
            const bool enc = event->disconnect.conn.sec_state.encrypted;
            ESP_LOGI(TAG, "BLE disconnect reason=0x%x encrypted=%d", event->disconnect.reason, enc);
            if (!enc) {
                const int64_t t = esp_timer_get_time();
                if (strcmp(a, s_stale_addr) != 0 || t - s_stale_first_us > 60000000LL) {
                    strncpy(s_stale_addr, a, sizeof(s_stale_addr) - 1);
                    s_stale_hits = 0;
                    s_stale_first_us = t;
                }
                if (++s_stale_hits >= 5 && !s_stale_warned) {
                    s_stale_warned = true;
                    ESP_LOGW(TAG, "peer keeps reconnecting without encryption (old pairing on that device?)");
                    (void)uart_link_send_notice("A device has an old Fidokey pairing: remove Fidokey there and pair again", true);
                }
            } else if (strcmp(a, s_stale_addr) == 0) {
                s_stale_addr[0] = 0;
                s_stale_hits = 0;
                s_stale_warned = false;
            }
        }
        rp_backup_restore(handle, "disconnected");
        ctapble_on_disconnect(handle);
        ble_hid_on_disconnect(handle);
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
        adv_episode_reset();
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
        adv_episode_reset();
        maybe_restart_adv();
        break;
    case BLE_GAP_EVENT_ENC_CHANGE: {
        int idx = conn_index(event->enc_change.conn_handle);
        lock();
        if (idx >= 0) s_conn_enc[idx] = (event->enc_change.status == 0);
        if (s_pair_conn == event->enc_change.conn_handle) clear_pair_locked();
        bump_seq();
        unlock();
        if (event->enc_change.status == 0) rp_backup_drop(event->enc_change.conn_handle);
        else rp_backup_restore(event->enc_change.conn_handle, "encryption failed");
        if (event->enc_change.status == 0) {
            ESP_LOGI(TAG, "BLE link encrypted");
            /* GATT layout changed (HID services added): tell bonded hosts to
             * re-discover instead of using their cached database. */
            ble_svc_gatt_changed(0x0001, 0xFFFF);
            remember_peer(event->enc_change.conn_handle);
        } else {
            ESP_LOGW(TAG, "BLE encryption failed status=%d", event->enc_change.status);
        }
        maybe_restart_adv();
        break;
    }
    case BLE_GAP_EVENT_SUBSCRIBE:
        ble_hid_on_subscribe(event);
        break;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) != 0)
            return BLE_GAP_REPEAT_PAIRING_IGNORE;
        /* The central lost its keys. NimBLE needs the old bond gone before it
         * re-pairs, so keep a copy and restore it unless the new pairing
         * (confirmed on the display) succeeds. */
        memset(&s_rp_backup, 0, sizeof(s_rp_backup));
        struct ble_store_key_sec key = {0};
        key.peer_addr = desc.peer_id_addr;
        s_rp_backup.have_our = ble_store_read_our_sec(&key, &s_rp_backup.our) == 0;
        s_rp_backup.have_peer = ble_store_read_peer_sec(&key, &s_rp_backup.peer) == 0;
        s_rp_backup.conn = event->repeat_pairing.conn_handle;
        s_rp_backup.valid = s_rp_backup.have_our || s_rp_backup.have_peer;
        ESP_LOGI(TAG, "bonded device asks to pair again (old bond kept until it succeeds)");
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
            pair_consent_touch();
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
    if (!s_stack_up || !s_want_adv) return;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return;
    if (s_scanning) return;
    if (ble_gap_adv_active()) return;                 /* already running: never start twice */
    const int64_t now_us = esp_timer_get_time();
    if (now_us < s_adv_retry_at_us) return;           /* backing off after a failure */
    /* Advertisement (31-byte budget): flags 3 + UUID16 list {0x1812,0xFFFD} 6 +
     * Service Data 0xFFFD 5 (FIDO flags: bit7 = pairing mode, bit6 = passkey
     * entry NOT required) + appearance 4 = 18 bytes.
     * Scan response: name (2+n, max 11 chars) <= 31. The unused display-status service was removed (SUR-56). */
    static const uint8_t fido_svc_data[3] = {0xFD, 0xFF, 0x80};
    struct ble_hs_adv_fields fields = {0};
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    static const ble_uuid16_t adv_uuids16[2] = {BLE_UUID16_INIT(0x1812), BLE_UUID16_INIT(0xFFFD)};
    fields.uuids16 = adv_uuids16;
    fields.num_uuids16 = 2;
    fields.uuids16_is_complete = 1;
    fields.svc_data_uuid16 = fido_svc_data;
    fields.svc_data_uuid16_len = sizeof(fido_svc_data);
    fields.appearance = BLE_FIDO_APPEARANCE;
    fields.appearance_is_present = 1;
    int frc = ble_gap_adv_set_fields(&fields);
    if (frc != 0) ESP_LOGW(TAG, "adv fields rc=%d", frc);
    struct ble_hs_adv_fields rsp = {0};
    size_t nlen = strlen(s_name);
    rsp.name = (uint8_t *)s_name;
    rsp.name_len = nlen > 11 ? 11 : nlen;
    rsp.name_is_complete = nlen <= 11;
    frc = ble_gap_adv_rsp_set_fields(&rsp);
    if (frc != 0) ESP_LOGW(TAG, "scan rsp rc=%d", frc);

    const bool slow = now_us >= s_adv_fast_until_us;
    struct ble_gap_adv_params adv = {0};
    adv.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv.disc_mode = BLE_GAP_DISC_MODE_GEN;
    adv.itvl_min = slow ? ADV_SLOW_ITVL_MIN : ADV_FAST_ITVL_MIN;
    adv.itvl_max = slow ? ADV_SLOW_ITVL_MAX : ADV_FAST_ITVL_MAX;
    int rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &adv, gap_event, NULL);
    if (rc == 0 || rc == BLE_HS_EALREADY) {
        if (rc == 0) {
            ESP_LOGI(TAG, "advertising as %s (%s)", s_name, slow ? "slow" : "fast");
            if (s_adv_fail_rc) ESP_LOGI(TAG, "advertising recovered after rc=%d", s_adv_fail_rc);
        }
        s_adv_slow = slow;
        s_adv_fail_rc = 0;
        s_adv_backoff_ms = 0;
        s_adv_retry_at_us = 0;
    } else {
        /* One warning per failure state (rc), then quiet exponential backoff. */
        if (rc != s_adv_fail_rc) ESP_LOGW(TAG, "adv start rc=%d (retrying with backoff)", rc);
        s_adv_fail_rc = rc;
        s_adv_backoff_ms = s_adv_backoff_ms ? s_adv_backoff_ms * 2 : 1000;
        if (s_adv_backoff_ms > 30000) s_adv_backoff_ms = 30000;
        s_adv_retry_at_us = now_us + (int64_t)s_adv_backoff_ms * 1000;
    }
    lock();
    bump_seq();
    unlock();
}

static int store_status_cb(struct ble_store_status_event *event, void *arg) {
    if (event->event_code == BLE_STORE_EVENT_OVERFLOW &&
        (event->overflow.obj_type == BLE_STORE_OBJ_TYPE_OUR_SEC ||
         event->overflow.obj_type == BLE_STORE_OBJ_TYPE_PEER_SEC)) {
        if (!pairing_mode_active()) {
            ESP_LOGW(TAG, "bond store full: new bond refused (not pairing on display)");
            (void)uart_link_send_notice("Bluetooth pairing list full: forget a device first", true);
            return BLE_HS_ESTORE_CAP;
        }
        int rc = ble_store_util_delete_oldest_peer();
        ESP_LOGW(TAG, "bond store full: oldest bond removed rc=%d", rc);
        (void)uart_link_send_notice("Pairing list was full: the oldest paired device was removed", true);
        return rc;
    }
    return ble_store_util_status_rr(event, arg);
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
    ble_svc_gap_device_appearance_set(BLE_FIDO_APPEARANCE);
    adv_episode_reset();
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
    ble_hs_cfg.sm_sc_only = 1;   /* Secure Connections only: no legacy pairing */
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.store_status_cb = store_status_cb;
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
    if (rc == 0) rc = ble_gatts_count_cfg(ble_hid_services());
    if (rc == 0) rc = ble_gatts_add_svcs(ble_hid_services());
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
        adv_episode_reset();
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
            adv_episode_reset();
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
    /* SUR-61: a scan needs no connection slot, so it is allowed with links up.
     * Only ble_ctrl_connect_addr() is limited by BLE_CTRL_MAX_CONN. */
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
    if (accept) pair_consent_touch();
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
    pair_consent_touch();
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

/* Advertising watchdog (cheap): every 2 s, only acts if advertising stopped
 * without a reason (start_advertise_cb applies backoff), and once per episode
 * moves from the fast to the slow advertising interval. */
void ble_ctrl_poll(void) {
    if (!s_stack_up || !s_want_adv) return;
    static TickType_t last;
    TickType_t now = xTaskGetTickCount();
    if ((now - last) < pdMS_TO_TICKS(2000)) return;
    last = now;
    if (s_scanning || ble_gap_disc_active() || ble_gap_conn_active()) return;
    if (s_conn_count >= BLE_CTRL_MAX_CONN) return;
    if (ble_gap_adv_active()) {
        if (!s_adv_slow && esp_timer_get_time() >= s_adv_fast_until_us && !pairing_mode_active()) {
            ESP_LOGI(TAG, "advertising: fast phase over, switching to slow interval");
            if (ble_gap_adv_stop() == 0) start_advertise_cb();
        }
        return;
    }
    start_advertise_cb();
}

__attribute__((unused)) static void auto_reconnect_disabled(void) {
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
int ble_ctrl_fido_notify(uint16_t conn, const uint8_t *data, size_t len) {
    (void)conn; (void)data; (void)len;
    return -1;
}
size_t ble_ctrl_fido_frag_len(uint16_t conn) { (void)conn; return 20; }

#endif
