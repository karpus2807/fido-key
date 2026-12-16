#include "ble_hid.h"

#include <string.h>
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "battery.h"
#include "esp_timer.h"

#if CONFIG_BT_ENABLED
#include "host/ble_hs.h"

static const char *TAG = "ble_hid";

/* Same report descriptor as the USB FIDO interface (no report IDs). */
static const uint8_t s_fido_map[] = {
    0x06,0xd0,0xf1, 0x09,0x01, 0xa1,0x01,
    0x09,0x20, 0x15,0x00, 0x26,0xff,0x00, 0x75,0x08, 0x95,0x40, 0x81,0x02,
    0x09,0x21, 0x15,0x00, 0x26,0xff,0x00, 0x75,0x08, 0x95,0x40, 0x91,0x02,
    0xc0
};
/* Boot-compatible keyboard: 8-byte input, 1-byte LED output (no report IDs). */
static const uint8_t s_kbd_map[] = {
    0x05,0x01, 0x09,0x06, 0xa1,0x01,
    0x05,0x07, 0x19,0xe0, 0x29,0xe7, 0x15,0x00, 0x25,0x01, 0x75,0x01, 0x95,0x08, 0x81,0x02,
    0x95,0x01, 0x75,0x08, 0x81,0x01,
    0x95,0x05, 0x75,0x01, 0x05,0x08, 0x19,0x01, 0x29,0x05, 0x91,0x02,
    0x95,0x01, 0x75,0x03, 0x91,0x01,
    0x95,0x06, 0x75,0x08, 0x15,0x00, 0x25,0x65, 0x05,0x07, 0x19,0x00, 0x29,0x65, 0x81,0x00,
    0xc0
};
static const uint8_t s_hid_info[4] = {0x11, 0x01, 0x00, 0x02}; /* HID 1.11, normally connectable */
/* PnP ID: USB vendor source, VID 0x303A, PID 0x4008, version 0x0100 (same as USB) */
static const uint8_t s_pnp_id[7] = {0x02, 0x3a, 0x30, 0x08, 0x40, 0x00, 0x01};

enum {
    A_FIDO_INFO = 1, A_FIDO_MAP, A_FIDO_CTRL, A_FIDO_IN, A_FIDO_OUT,
    A_KBD_INFO = 11, A_KBD_MAP, A_KBD_CTRL, A_KBD_IN, A_KBD_OUT,
    A_PNP = 20, A_MFR, A_MODEL,
    A_BATT = 30,
    D_FIDO_IN = 104, D_FIDO_OUT = 105, D_KBD_IN = 114, D_KBD_OUT = 115,
};

static uint16_t s_fido_in_handle, s_kbd_in_handle, s_batt_handle;

#define RXQ_DEPTH 16
typedef struct { uint16_t conn; uint8_t data[CTAPHID_FRAME_SIZE]; } hid_frame_t;
static QueueHandle_t s_rxq;
static StaticQueue_t s_rxq_ctl;
static ctaphid_t *s_hid;

/* CID -> connection map so replies go back to the requesting host. */
#define CID_MAP 8
static struct { uint32_t cid; uint16_t conn; } s_cid_map[CID_MAP];
static int s_cid_next;
static volatile uint16_t s_kbd_conn = BLE_HS_CONN_HANDLE_NONE;
static volatile uint32_t s_dead_mask;   /* bit per conn handle */
#ifdef FK_KBD_TRACE
static volatile uint16_t s_fido_conn = BLE_HS_CONN_HANDLE_NONE;
static volatile int s_last_rc;
#endif

static bool conn_secure(uint16_t conn) {
    struct ble_gap_conn_desc d;
    return ble_gap_conn_find(conn, &d) == 0 && d.sec_state.encrypted &&
           d.sec_state.authenticated && d.sec_state.bonded;
}

static int append(struct os_mbuf *om, const void *p, size_t n) {
    return os_mbuf_append(om, p, n) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int notify(uint16_t conn, uint16_t handle, const uint8_t *data, size_t len) {
    if (!conn_secure(conn)) return -1;
    for (int attempt = 0; attempt < 50; attempt++) {
        struct os_mbuf *om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
        if (om) {
            int rc = ble_gatts_notify_custom(conn, handle, om);
            if (rc == 0) return 0;
            if (rc != BLE_HS_ENOMEM) return rc;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return BLE_HS_ENOMEM;
}

static int chr_access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)attr;
    const int a = (int)(intptr_t)arg;
    const bool rd = ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR;
    const bool wr = ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR;
    switch (a) {
    case A_PNP: return rd ? append(ctxt->om, s_pnp_id, sizeof(s_pnp_id)) : BLE_ATT_ERR_UNLIKELY;
    case A_MFR: return rd ? append(ctxt->om, "Fidokey DIY", 11) : BLE_ATT_ERR_UNLIKELY;
    case A_MODEL: return rd ? append(ctxt->om, "Fidokey LAB ONLY", 16) : BLE_ATT_ERR_UNLIKELY;
    default: break;
    }
    if (!conn_secure(conn)) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    switch (a) {
    case A_FIDO_INFO: case A_KBD_INFO:
        return rd ? append(ctxt->om, s_hid_info, sizeof(s_hid_info)) : BLE_ATT_ERR_UNLIKELY;
    case A_FIDO_MAP:
        return rd ? append(ctxt->om, s_fido_map, sizeof(s_fido_map)) : BLE_ATT_ERR_UNLIKELY;
    case A_KBD_MAP:
        return rd ? append(ctxt->om, s_kbd_map, sizeof(s_kbd_map)) : BLE_ATT_ERR_UNLIKELY;
    case A_FIDO_CTRL: case A_KBD_CTRL:
        return 0; /* suspend / exit suspend: nothing to do */
    case A_FIDO_IN: {
        static const uint8_t z[CTAPHID_FRAME_SIZE];
        return rd ? append(ctxt->om, z, sizeof(z)) : BLE_ATT_ERR_UNLIKELY;
    }
    case A_KBD_IN: {
        static const uint8_t z[8];
        return rd ? append(ctxt->om, z, sizeof(z)) : BLE_ATT_ERR_UNLIKELY;
    }
    case A_KBD_OUT: {
        static uint8_t leds;
        if (rd) return append(ctxt->om, &leds, 1);
        if (wr) { uint16_t got = 0; (void)ble_hs_mbuf_to_flat(ctxt->om, &leds, 1, &got); return 0; }
        return BLE_ATT_ERR_UNLIKELY;
    }
    case A_FIDO_OUT: {
        if (rd) {
            static const uint8_t z[CTAPHID_FRAME_SIZE];
            return append(ctxt->om, z, sizeof(z));
        }
        if (!wr || !s_rxq) return BLE_ATT_ERR_UNLIKELY;
        /* Windows/Android write the 64-byte report; BlueZ forwards the hidraw
         * buffer including a leading report-ID byte 0 (65 bytes). */
        uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
        if (len == 0 || len > CTAPHID_FRAME_SIZE + 1) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        uint8_t raw[CTAPHID_FRAME_SIZE + 1];
        uint16_t got = 0;
        if (ble_hs_mbuf_to_flat(ctxt->om, raw, sizeof(raw), &got) != 0 || got != len) return BLE_ATT_ERR_UNLIKELY;
        const uint8_t *src = raw;
        if (len == CTAPHID_FRAME_SIZE + 1) {
            if (raw[0] != 0) { mbedtls_platform_zeroize(raw, sizeof(raw)); return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN; }
            src = raw + 1;
            len = CTAPHID_FRAME_SIZE;
        }
        hid_frame_t f;
        memset(&f, 0, sizeof(f));
        f.conn = conn;
        memcpy(f.data, src, len);
        mbedtls_platform_zeroize(raw, sizeof(raw));
        bool ok = xQueueSend(s_rxq, &f, 0) == pdTRUE;
        mbedtls_platform_zeroize(&f, sizeof(f));
        return ok ? 0 : BLE_ATT_ERR_PREPARE_QUEUE_FULL;
    }
    case A_BATT: {
        bat_status_t b;
        battery_get(&b);
        uint8_t pct = (b.percent >= 0 && b.percent <= 100) ? (uint8_t)b.percent : 100;
        return rd ? append(ctxt->om, &pct, 1) : BLE_ATT_ERR_UNLIKELY;
    }
    default:
        return BLE_ATT_ERR_UNLIKELY;
    }
}

static int dsc_access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)conn; (void)attr;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_DSC) return BLE_ATT_ERR_UNLIKELY;
    const int a = (int)(intptr_t)arg;
    uint8_t ref[2] = {0, (a == D_FIDO_IN || a == D_KBD_IN) ? 1 : 2}; /* report id 0, input/output */
    return append(ctxt->om, ref, sizeof(ref));
}

#define ENC_R  (BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN)
#define ENC_W  (BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN)
#define DSC_R  (BLE_ATT_F_READ | BLE_ATT_F_READ_ENC | BLE_ATT_F_READ_AUTHEN)
#define ARG(x) ((void *)(intptr_t)(x))

#define HID_SERVICE(INFO, MAP, CTRL, IN, OUT, DIN, DOUT, INHANDLE)                                   \
    {                                                                                                \
        .type = BLE_GATT_SVC_TYPE_PRIMARY,                                                           \
        .uuid = BLE_UUID16_DECLARE(0x1812),                                                          \
        .characteristics = (struct ble_gatt_chr_def[]) {                                             \
            {.uuid = BLE_UUID16_DECLARE(0x2A4A), .access_cb = chr_access, .arg = ARG(INFO), .flags = ENC_R}, \
            {.uuid = BLE_UUID16_DECLARE(0x2A4B), .access_cb = chr_access, .arg = ARG(MAP), .flags = ENC_R},  \
            {.uuid = BLE_UUID16_DECLARE(0x2A4C), .access_cb = chr_access, .arg = ARG(CTRL),              \
             .flags = BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN}, \
            {.uuid = BLE_UUID16_DECLARE(0x2A4D), .access_cb = chr_access, .arg = ARG(IN),                \
             .val_handle = INHANDLE, .flags = ENC_R | BLE_GATT_CHR_F_NOTIFY,                             \
             .descriptors = (struct ble_gatt_dsc_def[]) {                                                \
                 {.uuid = BLE_UUID16_DECLARE(0x2908), .att_flags = DSC_R, .access_cb = dsc_access, .arg = ARG(DIN)}, \
                 {0}}},                                                                                  \
            {.uuid = BLE_UUID16_DECLARE(0x2A4D), .access_cb = chr_access, .arg = ARG(OUT),               \
             .flags = ENC_R | ENC_W | BLE_GATT_CHR_F_WRITE_NO_RSP,                                       \
             .descriptors = (struct ble_gatt_dsc_def[]) {                                                \
                 {.uuid = BLE_UUID16_DECLARE(0x2908), .att_flags = DSC_R, .access_cb = dsc_access, .arg = ARG(DOUT)}, \
                 {0}}},                                                                                  \
            {0},                                                                                         \
        },                                                                                               \
    }

static const struct ble_gatt_svc_def s_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = BLE_UUID16_DECLARE(0x180A),
        .characteristics = (struct ble_gatt_chr_def[]) {
            {.uuid = BLE_UUID16_DECLARE(0x2A50), .access_cb = chr_access, .arg = ARG(A_PNP), .flags = BLE_GATT_CHR_F_READ},
            {.uuid = BLE_UUID16_DECLARE(0x2A29), .access_cb = chr_access, .arg = ARG(A_MFR), .flags = BLE_GATT_CHR_F_READ},
            {.uuid = BLE_UUID16_DECLARE(0x2A24), .access_cb = chr_access, .arg = ARG(A_MODEL), .flags = BLE_GATT_CHR_F_READ},
            {0},
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = BLE_UUID16_DECLARE(0x180F),
        .characteristics = (struct ble_gatt_chr_def[]) {
            {.uuid = BLE_UUID16_DECLARE(0x2A19), .access_cb = chr_access, .arg = ARG(A_BATT),
             .val_handle = &s_batt_handle, .flags = ENC_R | BLE_GATT_CHR_F_NOTIFY},
            {0},
        },
    },
    /* SUR-58: keyboard HID first. Android's HOGP host only uses the FIRST HID
     * service (0x1812) of a device; with FIDO first, Android never subscribed
     * the keyboard report and nothing was typed. Windows/Linux use both. */
    HID_SERVICE(A_KBD_INFO, A_KBD_MAP, A_KBD_CTRL, A_KBD_IN, A_KBD_OUT, D_KBD_IN, D_KBD_OUT, &s_kbd_in_handle),
    HID_SERVICE(A_FIDO_INFO, A_FIDO_MAP, A_FIDO_CTRL, A_FIDO_IN, A_FIDO_OUT, D_FIDO_IN, D_FIDO_OUT, &s_fido_in_handle),
    {0},
};

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint16_t conn_for_cid(uint32_t cid) {
    for (int i = 0; i < CID_MAP; i++)
        if (s_cid_map[i].conn != BLE_HS_CONN_HANDLE_NONE && s_cid_map[i].cid == cid) return s_cid_map[i].conn;
    return BLE_HS_CONN_HANDLE_NONE;
}

static void remember_cid(uint32_t cid, uint16_t conn) {
    for (int i = 0; i < CID_MAP; i++)
        if (s_cid_map[i].conn != BLE_HS_CONN_HANDLE_NONE && s_cid_map[i].cid == cid) { s_cid_map[i].conn = conn; return; }
    s_cid_map[s_cid_next].cid = cid;
    s_cid_map[s_cid_next].conn = conn;
    s_cid_next = (s_cid_next + 1) % CID_MAP;
}

static void emit(const uint8_t frame[CTAPHID_FRAME_SIZE], void *ctx) {
    (void)ctx;
    uint32_t cid = be32(frame);
    uint16_t conn = conn_for_cid(cid);
    if (conn == BLE_HS_CONN_HANDLE_NONE) return;
    /* INIT replies on the broadcast CID carry the new CID: map it too. */
    if (cid == CTAPHID_BROADCAST && frame[4] == 0x86 && frame[6] >= 17)
        remember_cid(be32(frame + 7 + 8), conn);
    if (notify(conn, s_fido_in_handle, frame, CTAPHID_FRAME_SIZE) != 0)
        ESP_LOGW(TAG, "FIDO HID notify failed");
}

static uint32_t rnd(void *ctx) { (void)ctx; return esp_random(); }

void ble_hid_init(void) {
    if (s_hid) return;
    for (int i = 0; i < CID_MAP; i++) s_cid_map[i].conn = BLE_HS_CONN_HANDLE_NONE;
    uint8_t *qs = heap_caps_calloc(RXQ_DEPTH, sizeof(hid_frame_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    ctaphid_t *h = heap_caps_calloc(1, sizeof(ctaphid_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!qs || !h) {
        ESP_LOGE(TAG, "no memory for BLE HID");
        heap_caps_free(qs);
        heap_caps_free(h);
        return;
    }
    s_rxq = xQueueCreateStatic(RXQ_DEPTH, sizeof(hid_frame_t), qs, &s_rxq_ctl);
    ctaphid_init(h, emit, rnd, NULL);
    s_hid = h;
    ESP_LOGI(TAG, "BLE HID (FIDO + keyboard) ready");
}

ctaphid_t *ble_hid_ctaphid(void) { return s_hid; }
const struct ble_gatt_svc_def *ble_hid_services(void) { return s_services; }

void ble_hid_poll(uint32_t now) {
    if (!s_hid) return;
    uint32_t dead = __atomic_exchange_n(&s_dead_mask, 0, __ATOMIC_ACQ_REL);
    if (dead) {
        for (int i = 0; i < CID_MAP; i++)
            if (s_cid_map[i].conn < 32 && (dead & (1u << s_cid_map[i].conn)))
                s_cid_map[i].conn = BLE_HS_CONN_HANDLE_NONE;
    }
    hid_frame_t f;
    for (int i = 0; i < RXQ_DEPTH && xQueueReceive(s_rxq, &f, 0) == pdTRUE; i++) {
        remember_cid(be32(f.data), f.conn);
        ctaphid_receive(s_hid, f.data, now);
        mbedtls_platform_zeroize(&f, sizeof(f));
    }
    ctaphid_tick(s_hid, now);
}

void ble_hid_on_subscribe(const struct ble_gap_event *ev) {
    ESP_LOGI(TAG, "HID subscribe conn=%u attr=%u notify=%d reason=%d (%s)",
             (unsigned)ev->subscribe.conn_handle, (unsigned)ev->subscribe.attr_handle,
             (int)ev->subscribe.cur_notify, (int)ev->subscribe.reason,
             ev->subscribe.attr_handle == s_kbd_in_handle ? "keyboard"
             : ev->subscribe.attr_handle == s_fido_in_handle ? "fido" : "other");
#ifdef FK_KBD_TRACE
    if (ev->subscribe.attr_handle == s_fido_in_handle) {
        if (ev->subscribe.cur_notify) s_fido_conn = ev->subscribe.conn_handle;
        else if (s_fido_conn == ev->subscribe.conn_handle) s_fido_conn = BLE_HS_CONN_HANDLE_NONE;
    }
#endif
    if (ev->subscribe.attr_handle == s_kbd_in_handle) {
        if (ev->subscribe.cur_notify) s_kbd_conn = ev->subscribe.conn_handle;
        else if (s_kbd_conn == ev->subscribe.conn_handle) s_kbd_conn = BLE_HS_CONN_HANDLE_NONE;
    }
}

void ble_hid_on_disconnect(uint16_t conn) {
    if (s_kbd_conn == conn) s_kbd_conn = BLE_HS_CONN_HANDLE_NONE;
#ifdef FK_KBD_TRACE
    if (s_fido_conn == conn) s_fido_conn = BLE_HS_CONN_HANDLE_NONE;
#endif
    if (conn < 32) __atomic_fetch_or(&s_dead_mask, 1u << conn, __ATOMIC_ACQ_REL);
}

bool ble_hid_kbd_ready(void) {
    uint16_t c = s_kbd_conn;
    if (c == BLE_HS_CONN_HANDLE_NONE) return false;
    if (!conn_secure(c)) {
        static uint32_t last;
        uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
        if (now - last > 5000) {
            last = now;
            ESP_LOGW(TAG, "BLE keyboard subscribed but link not encrypted+authenticated+bonded");
        }
        return false;
    }
    return true;
}

bool ble_hid_kbd_send(const uint8_t report[8]) {
    uint16_t c = s_kbd_conn;
    if (c == BLE_HS_CONN_HANDLE_NONE) return false;
    int rc = notify(c, s_kbd_in_handle, report, 8);
#ifdef FK_KBD_TRACE
    s_last_rc = rc;
#endif
    if (rc != 0) ESP_LOGW(TAG, "keyboard notify failed rc=%d", rc);
    return rc == 0;
}

#ifdef FK_KBD_TRACE
void ble_hid_trace_state(bool *kbd_sub, bool *fido_sub, bool *secure, int *conn_count) {
    int n = 0;
    for (uint16_t h = 0; h < 16; h++) {
        struct ble_gap_conn_desc d;
        if (ble_gap_conn_find(h, &d) == 0) n++;
    }
    *conn_count = n;
    *kbd_sub = s_kbd_conn != BLE_HS_CONN_HANDLE_NONE;
    *fido_sub = s_fido_conn != BLE_HS_CONN_HANDLE_NONE;
    *secure = *kbd_sub && conn_secure(s_kbd_conn);
}
int ble_hid_trace_rc(void) { return s_last_rc; }
#endif

#else
void ble_hid_init(void) {}
void ble_hid_poll(uint32_t now_ms) { (void)now_ms; }
ctaphid_t *ble_hid_ctaphid(void) { return NULL; }
void ble_hid_on_subscribe(const struct ble_gap_event *ev) { (void)ev; }
void ble_hid_on_disconnect(uint16_t conn) { (void)conn; }
bool ble_hid_kbd_ready(void) { return false; }
bool ble_hid_kbd_send(const uint8_t report[8]) { (void)report; return false; }
#ifdef FK_KBD_TRACE
void ble_hid_trace_state(bool *kbd_sub, bool *fido_sub, bool *secure, int *conn_count) { *kbd_sub = *fido_sub = *secure = false; *conn_count = 0; }
int ble_hid_trace_rc(void) { return 0; }
#endif
#endif
