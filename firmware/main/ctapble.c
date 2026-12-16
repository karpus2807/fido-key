#include "ctapble.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/platform_util.h"

#include "ble_ctrl.h"
#include "ctaphid.h"
#include "fido_crypto.h"
#include "fido_engine.h"

static const char *TAG = "ctapble";

/* BLE framing commands (CTAP 2.x 11.4.1) */
#define BLE_CMD_PING      0x81
#define BLE_CMD_KEEPALIVE 0x82
#define BLE_CMD_MSG       0x83
#define BLE_CMD_CANCEL    0xBE
#define BLE_CMD_ERROR     0xBF
/* ERROR codes */
#define BLE_ERR_INVALID_CMD 0x01
#define BLE_ERR_INVALID_LEN 0x03
#define BLE_ERR_INVALID_SEQ 0x04
#define BLE_ERR_REQ_TIMEOUT 0x05
#define BLE_ERR_BUSY        0x06
#define BLE_ERR_OTHER       0x7F
/* KEEPALIVE status */
#define KA_PROCESSING 0x01
#define KA_UP_NEEDED  0x02

#define TOUCH_TIMEOUT_MS   30000u
#define UNLOCK_TIMEOUT_MS  120000u
#define FRAGMENT_GAP_MS    10000u   /* BLE is slower than USB between fragments */
#define KEEPALIVE_EVERY_MS 500u
#define RX_QUEUE_DEPTH     8

typedef struct {
    uint16_t conn;
    uint16_t len;
    uint8_t data[CTAPBLE_MAX_FRAG];
} frag_t;

typedef struct {
    bool active;
    bool waiting;
    bool waiting_unlock;   /* locked: held until the display boot unlock */
    uint16_t conn;
    uint8_t cmd;
    uint16_t expected;
    uint16_t received;
    uint8_t next_seq;
    uint32_t started_ms;
    uint32_t last_frag_ms;
    uint32_t last_ka_ms;
    uint32_t nonce;
} txn_t;

static QueueHandle_t s_rxq;
static StaticQueue_t s_rxq_ctl;
static uint8_t *s_rxq_storage;
static uint8_t *s_msg;        /* CTAPBLE_MAX_MSG, assembled request */
static uint8_t *s_resp;       /* FIDO_CBOR_LIMIT response */
static uint8_t *s_out;        /* 3 + FIDO_CBOR_LIMIT framed response */
static txn_t s_txn;
static volatile uint32_t s_dead_mask;   /* bit per conn handle (handles are small) */

static void *psram_or_internal(size_t n) {
    void *p = heap_caps_calloc(1, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) p = heap_caps_calloc(1, n, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    return p;
}

void ctapble_init(void) {
    if (s_rxq) return;
    s_rxq_storage = psram_or_internal(sizeof(frag_t) * RX_QUEUE_DEPTH);
    s_msg = psram_or_internal(CTAPBLE_MAX_MSG);
    s_resp = psram_or_internal(FIDO_CBOR_LIMIT);
    s_out = psram_or_internal(3 + FIDO_CBOR_LIMIT);
    if (!s_rxq_storage || !s_msg || !s_resp || !s_out) {
        ESP_LOGE(TAG, "no memory for BLE FIDO buffers");
        return;
    }
    s_rxq = xQueueCreateStatic(RX_QUEUE_DEPTH, sizeof(frag_t), s_rxq_storage, &s_rxq_ctl);
    memset(&s_txn, 0, sizeof(s_txn));
    ESP_LOGI(TAG, "BLE FIDO transport ready (max msg %u, max frag %u)",
             (unsigned)CTAPBLE_MAX_MSG, (unsigned)CTAPBLE_MAX_FRAG);
}

bool ctapble_rx_fragment(uint16_t conn, const uint8_t *data, size_t len) {
    if (!s_rxq || !data || len == 0 || len > CTAPBLE_MAX_FRAG) return false;
    frag_t f;
    f.conn = conn;
    f.len = (uint16_t)len;
    memcpy(f.data, data, len);
    bool ok = xQueueSend(s_rxq, &f, 0) == pdTRUE;
    mbedtls_platform_zeroize(&f, sizeof(f));
    return ok;
}

void ctapble_on_disconnect(uint16_t conn) {
    if (conn < 32) __atomic_fetch_or(&s_dead_mask, 1u << conn, __ATOMIC_ACQ_REL);
}

static void reset_txn(void) {
    if (s_msg) mbedtls_platform_zeroize(s_msg, CTAPBLE_MAX_MSG);
    memset(&s_txn, 0, sizeof(s_txn));
}

/* Fragment a framed message to the client's fidoStatus notifications. */
static void send_frame(uint16_t conn, uint8_t cmd, const uint8_t *data, size_t n) {
    if (n > FIDO_CBOR_LIMIT) { cmd = BLE_CMD_ERROR; static const uint8_t e = BLE_ERR_OTHER; data = &e; n = 1; }
    size_t frag = ble_ctrl_fido_frag_len(conn);
    if (frag < 20) frag = 20;
    if (frag > CTAPBLE_MAX_FRAG) frag = CTAPBLE_MAX_FRAG;
    uint8_t buf[CTAPBLE_MAX_FRAG];
    buf[0] = cmd;
    buf[1] = (uint8_t)(n >> 8);
    buf[2] = (uint8_t)n;
    size_t take = n < frag - 3 ? n : frag - 3;
    if (take) memcpy(buf + 3, data, take);
    if (ble_ctrl_fido_notify(conn, buf, 3 + take) != 0) goto out;
    size_t off = take;
    uint8_t seq = 0;
    while (off < n) {
        take = (n - off) < frag - 1 ? (n - off) : frag - 1;
        buf[0] = seq;
        seq = (uint8_t)((seq + 1) & 0x7F);
        memcpy(buf + 1, data + off, take);
        if (ble_ctrl_fido_notify(conn, buf, 1 + take) != 0) break;
        off += take;
    }
out:
    mbedtls_platform_zeroize(buf, sizeof(buf));
}

static void send_error(uint16_t conn, uint8_t code) { send_frame(conn, BLE_CMD_ERROR, &code, 1); }

static void send_keepalive(uint16_t conn, uint8_t status) {
    uint8_t f[4] = {BLE_CMD_KEEPALIVE, 0x00, 0x01, status};
    (void)ble_ctrl_fido_notify(conn, f, sizeof(f));
}

/* KEEPALIVE(PROCESSING) during a long synchronous command (PIN PBKDF2). */
typedef struct { uint16_t conn; int64_t last_us; } ka_ctx_t;
static void ka_progress(void *arg) {
    ka_ctx_t *k = (ka_ctx_t *)arg;
    int64_t now = esp_timer_get_time();
    if (now - k->last_us < (int64_t)KEEPALIVE_EVERY_MS * 1000) return;
    k->last_us = now;
    send_keepalive(k->conn, KA_PROCESSING);
}

static void reply_msg(uint16_t conn, size_t n) { send_frame(conn, BLE_CMD_MSG, s_resp, n); }

static void dispatch(uint32_t now) {
    const uint16_t conn = s_txn.conn;
    if (s_txn.cmd == BLE_CMD_PING) {
        send_frame(conn, BLE_CMD_PING, s_msg, s_txn.expected);
        reset_txn();
        return;
    }
    if (s_txn.cmd != BLE_CMD_MSG || s_txn.expected == 0) {
        send_error(conn, BLE_ERR_INVALID_CMD);
        reset_txn();
        return;
    }
    const uint8_t *p = s_msg;
    const size_t len = s_txn.expected;
    size_t n = 0;
    if ((p[0] == 0x01 || p[0] == 0x02) && !fc_is_unlocked()) {
        /* Locked: never fall back to a browser PIN; wait for the display. */
        s_txn.waiting_unlock = true;
        s_txn.started_ms = now;
        s_txn.last_ka_ms = 0;
        ESP_LOGI(TAG, "BLE request waiting for display unlock (op 0x%02x)", p[0]);
        return;
    }
    s_txn.waiting_unlock = false;
    /* Same routing as CTAPHID: validate first, then wait for a fresh
     * display/button approval only if the engine says UP is required. */
    if (fc_is_unlocked() && (p[0] == 0x01 || (p[0] == 0x02 && !fido_is_preflight(p, len)))) {
        fido_execute(p, len, false, s_resp, &n);
        if (n == 0 || s_resp[0] != 0x3b) {
            reply_msg(conn, n);
            reset_txn();
            return;
        }
        s_txn.waiting = true;
        s_txn.started_ms = now;
        s_txn.last_ka_ms = 0;
        do { s_txn.nonce = esp_random(); } while (!s_txn.nonce);
        ESP_LOGI(TAG, "BLE request waiting for approval (op 0x%02x)", p[0]);
        return;
    }
    ka_ctx_t k = {.conn = conn, .last_us = esp_timer_get_time()};
    fc_set_progress_cb(ka_progress, &k);
    fido_execute(p, len, false, s_resp, &n);
    fc_set_progress_cb(NULL, NULL);
    reply_msg(conn, n);
    reset_txn();
}

static void handle_fragment(const frag_t *f, uint32_t now) {
    const uint8_t *d = f->data;
    if (d[0] & 0x80) {
        if (f->len < 3) { send_error(f->conn, BLE_ERR_INVALID_LEN); return; }
        const uint8_t cmd = d[0];
        const uint16_t total = (uint16_t)((d[1] << 8) | d[2]);
        if (cmd == BLE_CMD_CANCEL) {
            if (s_txn.active && s_txn.conn == f->conn) {
                const bool waiting = s_txn.waiting || s_txn.waiting_unlock;
                reset_txn();
                if (waiting) {
                    s_resp[0] = 0x2d; /* CTAP2_ERR_KEEPALIVE_CANCEL */
                    reply_msg(f->conn, 1);
                }
            }
            return;
        }
        if (s_txn.active) {   /* one request at a time, also across connections */
            send_error(f->conn, BLE_ERR_BUSY);
            return;
        }
        if (ctaphid_transport_busy()) {   /* USB has a request in flight */
            send_error(f->conn, BLE_ERR_BUSY);
            return;
        }
        if (cmd != BLE_CMD_PING && cmd != BLE_CMD_MSG) {
            send_error(f->conn, BLE_ERR_INVALID_CMD);
            return;
        }
        if (total > CTAPBLE_MAX_MSG || (cmd == BLE_CMD_MSG && total > CTAPHID_MAX_MSG)) {
            send_error(f->conn, BLE_ERR_INVALID_LEN);
            return;
        }
        size_t take = f->len - 3;
        if (take > total) { send_error(f->conn, BLE_ERR_INVALID_LEN); return; }
        memset(&s_txn, 0, sizeof(s_txn));
        s_txn.active = true;
        s_txn.conn = f->conn;
        s_txn.cmd = cmd;
        s_txn.expected = total;
        s_txn.received = (uint16_t)take;
        s_txn.started_ms = now;
        s_txn.last_frag_ms = now;
        if (take) memcpy(s_msg, d + 3, take);
    } else {
        if (!s_txn.active || s_txn.waiting || s_txn.waiting_unlock || s_txn.conn != f->conn) return; /* stray */
        if (d[0] != s_txn.next_seq) {
            uint16_t c = s_txn.conn;
            reset_txn();
            send_error(c, BLE_ERR_INVALID_SEQ);
            return;
        }
        size_t take = f->len - 1;
        if ((size_t)s_txn.received + take > s_txn.expected) {
            uint16_t c = s_txn.conn;
            reset_txn();
            send_error(c, BLE_ERR_INVALID_LEN);
            return;
        }
        memcpy(s_msg + s_txn.received, d + 1, take);
        s_txn.received = (uint16_t)(s_txn.received + take);
        s_txn.next_seq = (uint8_t)((s_txn.next_seq + 1) & 0x7F);
        s_txn.last_frag_ms = now;
    }
    if (s_txn.active && !s_txn.waiting && !s_txn.waiting_unlock && s_txn.received == s_txn.expected) dispatch(now);
}

void ctapble_poll(uint32_t now) {
    if (!s_rxq) return;
    uint32_t dead = __atomic_exchange_n(&s_dead_mask, 0, __ATOMIC_ACQ_REL);
    if (dead && s_txn.active && s_txn.conn < 32 && (dead & (1u << s_txn.conn))) {
        ESP_LOGI(TAG, "BLE client disconnected; request dropped");
        reset_txn();
    }
    frag_t f;
    for (int i = 0; i < RX_QUEUE_DEPTH && xQueueReceive(s_rxq, &f, 0) == pdTRUE; i++) {
        handle_fragment(&f, now);
        mbedtls_platform_zeroize(&f, sizeof(f));
    }
    if (!s_txn.active) return;
    if (s_txn.waiting_unlock) {
        if (fc_is_unlocked()) { dispatch(now); return; }   /* resume: dry check + approval */
        if ((uint32_t)(now - s_txn.started_ms) > UNLOCK_TIMEOUT_MS) {
            uint16_t c = s_txn.conn;
            reset_txn();
            s_resp[0] = 0x2f; /* CTAP2_ERR_USER_ACTION_TIMEOUT */
            reply_msg(c, 1);
            return;
        }
        if (!s_txn.last_ka_ms || (uint32_t)(now - s_txn.last_ka_ms) >= KEEPALIVE_EVERY_MS) {
            s_txn.last_ka_ms = now ? now : 1;
            send_keepalive(s_txn.conn, KA_UP_NEEDED);
        }
        return;
    }
    if (s_txn.waiting) {
        if ((uint32_t)(now - s_txn.started_ms) > TOUCH_TIMEOUT_MS) {
            uint16_t c = s_txn.conn;
            reset_txn();
            s_resp[0] = 0x2f; /* CTAP2_ERR_USER_ACTION_TIMEOUT */
            reply_msg(c, 1);
            return;
        }
        if (!s_txn.last_ka_ms || (uint32_t)(now - s_txn.last_ka_ms) >= KEEPALIVE_EVERY_MS) {
            s_txn.last_ka_ms = now ? now : 1;
            send_keepalive(s_txn.conn, KA_UP_NEEDED);
        }
    } else if ((uint32_t)(now - s_txn.last_frag_ms) > FRAGMENT_GAP_MS) {
        uint16_t c = s_txn.conn;
        reset_txn();
        send_error(c, BLE_ERR_REQ_TIMEOUT);
    }
}

bool ctapble_active(void) { return s_txn.active; }
bool ctapble_waiting_for_touch(void) { return s_txn.active && s_txn.waiting; }
bool ctapble_waiting_for_unlock(void) { return s_txn.active && s_txn.waiting_unlock; }
uint8_t ctapble_pending_op(void) { return ctapble_waiting_for_touch() ? s_msg[0] : 0; }
uint32_t ctapble_approval_nonce(void) { return ctapble_waiting_for_touch() ? s_txn.nonce : 0; }
uint32_t ctapble_started_ms(void) { return s_txn.started_ms; }

bool ctapble_touch_for_nonce(uint32_t nonce, uint32_t now) {
    if (!ctapble_waiting_for_touch()) return false;
    if (nonce && nonce != s_txn.nonce) return false;
    if ((uint32_t)(now - s_txn.started_ms) < 120u) return false; /* needs a NEW edge */
    size_t n = 0;
    uint16_t c = s_txn.conn;
    fido_execute(s_msg, s_txn.expected, true, s_resp, &n);
    reply_msg(c, n);
    reset_txn();
    return true;
}

bool ctapble_reject_for_nonce(uint32_t nonce) {
    if (!nonce || !ctapble_waiting_for_touch() || nonce != s_txn.nonce) return false;
    uint16_t c = s_txn.conn;
    reset_txn();
    s_resp[0] = 0x27; /* CTAP2_ERR_OPERATION_DENIED */
    reply_msg(c, 1);
    return true;
}
