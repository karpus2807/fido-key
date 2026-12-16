#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "net_mgr.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t uart_link_init(void);
esp_err_t uart_link_set_status(const char *json);
/* True while the last status set has not been handed to the UART yet. */
bool uart_link_status_pending(void);
esp_err_t uart_link_send_led(uint8_t r, uint8_t g, uint8_t b);
void uart_link_resend_led(void);
esp_err_t uart_link_send_msg(const char *text);
/* Toast text with an explicit kind: sent as "MSGE <text>" (error) or
 * "MSGI <text>" (info). Plain "MSG <text>" stays for legacy/system messages. */
esp_err_t uart_link_send_notice(const char *text, bool is_error);
esp_err_t uart_link_reboot_display(void);
/* Factory-reset countdown on the display: n=10..1 seconds left, 0 = release now, -1 = hide. */
void uart_link_send_countdown(int n);
/* SUR-65 OTA progress on the display: "OTA n", n=0..100 percent, 101 = restarting,
 * -1 = update failed (the display hides the overlay). */
void uart_link_send_ota(int n);
bool uart_link_take_ready(void);
bool uart_link_take_approval(uint32_t *nonce);
bool uart_link_take_rejection(uint32_t *nonce);
bool uart_link_take_wifi(bool *enabled);
bool uart_link_take_sta(bool *enabled);
bool uart_link_take_ble(bool *enabled);
bool uart_link_take_refresh(void);
bool uart_link_take_wifi_scan(void);
bool uart_link_take_wifi_disconnect(void);
bool uart_link_take_wifi_connect(net_sta_cfg_t *cfg);
bool uart_link_take_wifi_forget(char *ssid, size_t ssid_size);
bool uart_link_take_totp_add(char *name, size_t name_size,
                             char *secret, size_t secret_size,
                             uint8_t *kind, uint8_t *digits, uint16_t *period,
                             uint64_t *counter,
                             char *issuer, size_t issuer_size,
                             char *account, size_t account_size);
bool uart_link_take_totp_del(int *index);
bool uart_link_take_otp_type(int *index);
bool uart_link_take_type_enter(bool *enabled);
bool uart_link_take_pin_change(char *old_pin, size_t old_size,
                               char *new_pin, size_t new_size);
bool uart_link_take_pin_set(char *new_pin, size_t new_size);
/* Boot unlock PIN typed on the display (copied out and wiped). */
bool uart_link_take_unlock(char *pin, size_t pin_size);
/* "Lock" button on the display. */
bool uart_link_take_lock(void);
bool uart_link_take_ap_pass(char *pass, size_t pass_size);
bool uart_link_take_ble_scan(void);
bool uart_link_take_ble_connect(char *addr, size_t addr_size);
bool uart_link_take_ble_disconnect(char *addr, size_t addr_size);
bool uart_link_take_ble_forget(char *addr, size_t addr_size);
bool uart_link_take_ble_pair(bool *accept);
bool uart_link_take_ble_passkey(uint32_t *passkey);

#ifdef __cplusplus
}
#endif
