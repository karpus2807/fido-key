#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CTAPHID_FRAME_SIZE 64
#define CTAPHID_MAX_MSG 1024
#define CTAPHID_MAX_CHANNELS 16
#define CTAPHID_BROADCAST 0xffffffffu

typedef void (*ctaphid_emit_t)(const uint8_t frame[CTAPHID_FRAME_SIZE], void *ctx);
typedef uint32_t (*ctaphid_random_t)(void *ctx);

typedef struct {
    uint32_t channels[CTAPHID_MAX_CHANNELS];
    uint32_t channel_last_seen_ms[CTAPHID_MAX_CHANNELS];
    uint32_t active_cid;
    uint32_t started_ms;
    uint32_t last_keepalive_ms;
    bool waiting_for_touch;
    /* makeCredential/getAssertion received while the key is locked: held
     * (KEEPALIVE UP_NEEDED) until the PIN is entered on the display. */
    bool waiting_for_unlock;
    uint32_t unlock_started_ms;
    uint16_t expected;
    uint16_t received;
    uint8_t next_seq;
    uint8_t pending_cmd;
    uint32_t approval_nonce;
    uint8_t buffer[CTAPHID_MAX_MSG];
    ctaphid_emit_t emit;
    ctaphid_random_t random;
    void *ctx;
} ctaphid_t;

void ctaphid_init(ctaphid_t *h, ctaphid_emit_t emit, ctaphid_random_t rnd, void *ctx);
/* True while a CTAPHID transport (USB or BLE HID) has a request in flight (used by BLE to answer
 * BUSY so only one CTAP request runs at a time across transports). */
bool ctaphid_transport_busy(void);
void ctaphid_receive(ctaphid_t *h, const uint8_t packet[CTAPHID_FRAME_SIZE], uint32_t ms);
void ctaphid_tick(ctaphid_t *h, uint32_t ms);
/* How long a request waits for the boot unlock on the display. */
#define CTAPHID_UNLOCK_WAIT_MS 120000u

/* Fresh button press after request; never pre-authorizes operations. */
void ctaphid_touch(ctaphid_t *h, uint32_t ms);
bool ctaphid_touch_for_nonce(ctaphid_t *h, uint32_t nonce, uint32_t ms);
bool ctaphid_reject_for_nonce(ctaphid_t *h, uint32_t nonce);
