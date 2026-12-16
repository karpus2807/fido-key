#pragma once
/* BLE HID-over-GATT (HOGP): makes the key appear to a Bluetooth host exactly
 * like the USB device: a FIDO CTAPHID interface (usage page 0xF1D0, 64-byte
 * reports, no report IDs) and a boot-style keyboard for OTP auto-type.
 * Each is its own HID service instance (2x 0x1812) so FIDO stays report-ID
 * free (libfido2 / browsers expect plain 64-byte reports). */
#include <stdbool.h>
#include <stdint.h>
#include "ctaphid.h"

struct ble_gatt_svc_def;
struct ble_gap_event;

const struct ble_gatt_svc_def *ble_hid_services(void);

void ble_hid_init(void);                       /* before ble_ctrl_init() */
void ble_hid_poll(uint32_t now_ms);            /* main FIDO loop */
ctaphid_t *ble_hid_ctaphid(void);              /* NULL if init failed */
void ble_hid_on_subscribe(const struct ble_gap_event *ev);   /* host task */
void ble_hid_on_disconnect(uint16_t conn);                   /* host task */

/* Keyboard: true if a bonded host is connected and subscribed. */
bool ble_hid_kbd_ready(void);
/* 8-byte boot keyboard input report (mod, 0, k1..k6). */
bool ble_hid_kbd_send(const uint8_t report[8]);

#ifdef FK_KBD_TRACE
/* Trace only: subscription state per HID service (no secrets). */
void ble_hid_trace_state(bool *kbd_sub, bool *fido_sub, bool *secure, int *conn_count);
int ble_hid_trace_rc(void);   /* result of the last keyboard notify (0 = ok) */
#endif
