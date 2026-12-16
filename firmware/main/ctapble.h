#pragma once
/* FIDO CTAP2 over BLE (CTAP 2.x section 11.4): framing + transaction state.
 * The GATT service itself lives in ble_ctrl.c. Fragments written to
 * fidoControlPoint by the NimBLE host task are queued here and handled in the
 * main FIDO loop (same task as CTAPHID), so USB and BLE requests are executed
 * one at a time by the same fido_engine. Replies go back to the BLE
 * connection the request came from. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Largest assembled BLE message we accept. CTAP maxMsgSize (getInfo) is 1024,
 * so 1600 leaves headroom for framing; anything larger is rejected with
 * ERR_INVALID_LEN instead of overflowing. */
#define CTAPBLE_MAX_MSG 1600
/* Largest single fragment (fidoControlPointLength upper bound). */
#define CTAPBLE_MAX_FRAG 512

void ctapble_init(void);
/* NimBLE host task: copy one control-point write into the queue. */
bool ctapble_rx_fragment(uint16_t conn, const uint8_t *data, size_t len);
/* NimBLE host task: a connection went away. */
void ctapble_on_disconnect(uint16_t conn);

/* Main FIDO loop. */
void ctapble_poll(uint32_t now_ms);
bool ctapble_active(void);             /* a BLE transaction is in progress */
bool ctapble_waiting_for_touch(void);
bool ctapble_waiting_for_unlock(void);  /* held until the PIN is entered on the display */
uint8_t ctapble_pending_op(void);       /* CTAP command byte while waiting */
uint32_t ctapble_approval_nonce(void);
uint32_t ctapble_started_ms(void);
/* nonce 0 = physical button (accepted for the current transaction). */
bool ctapble_touch_for_nonce(uint32_t nonce, uint32_t now_ms);
bool ctapble_reject_for_nonce(uint32_t nonce);
