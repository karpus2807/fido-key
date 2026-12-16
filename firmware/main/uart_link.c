#include "esp_attr.h"
#include "uart_link.h"

#include <stdio.h>
#include <string.h>

#include "display_command.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define LINK_UART UART_NUM_1
#define LINK_TX_GPIO 18
#define LINK_RX_GPIO 17
#define LINK_BAUD 115200
#define LINK_BUFFER 4096
/* Modest TX ring so status/notice writes return without waiting for the FIFO
 * (must be 0 or > UART FIFO size; 2 KB keeps internal heap use small). */
#define LINK_TX_BUFFER 2048
#define LINK_STATUS 8192

static const char *TAG = "uart_link";
static char s_rx[LINK_BUFFER];   /* Internal RAM on purpose: unlock/PIN-change frames pass
                                   * through this line buffer, and secrets never go to PSRAM. */
static size_t s_rx_len;
static char *s_status;
static char *s_tx_status;
static size_t s_status_len;
/* Mutex (not a critical section): copying up to 8 KB from PSRAM with interrupts
 * disabled stalls the system. */
static portMUX_TYPE s_status_init_mux = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_status_mu;
static volatile uint8_t s_status_flush;
static volatile uint32_t s_status_updated_ms; /* when the FIDO loop last produced a status */
static void status_lock(void) {
    if (!s_status_mu) {
        SemaphoreHandle_t fresh = xSemaphoreCreateMutex();
        portENTER_CRITICAL(&s_status_init_mux);
        if (!s_status_mu) { s_status_mu = fresh; fresh = NULL; }
        portEXIT_CRITICAL(&s_status_init_mux);
        if (fresh) vSemaphoreDelete(fresh);
    }
    if (s_status_mu) xSemaphoreTake(s_status_mu, portMAX_DELAY);
}
static void status_unlock(void) {
    if (s_status_mu) xSemaphoreGive(s_status_mu);
}
static uint8_t s_led_r, s_led_g, s_led_b;
static volatile uint8_t s_led_dirty = 1; /* send LED 0 0 0 at boot */
static portMUX_TYPE s_led_lock = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_connect_lock = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t s_approval_nonce;
static volatile uint32_t s_rejection_nonce;
static volatile int8_t s_wifi_cmd = -1;
static volatile int8_t s_sta_cmd = -1;
static volatile uint8_t s_refresh_cmd;
static volatile uint8_t s_wifi_scan_cmd;
static volatile uint8_t s_wifi_disconnect_cmd;
static net_sta_cfg_t s_connect_cfg;
static volatile uint8_t s_wifi_connect_cmd;
static volatile uint8_t s_wifi_forget_cmd;
static char s_wifi_forget_ssid[33];
static volatile int8_t s_ble_cmd = -1;
static char s_totp_name[48];
static char s_totp_issuer[40];
static char s_totp_account[48];
static char s_totp_secret[89];
static uint8_t s_totp_kind;
static uint8_t s_totp_digits;
static uint16_t s_totp_period;
static uint64_t s_totp_counter;
static volatile uint8_t s_totp_add_cmd;
static volatile int s_totp_del_index = -1;
static volatile int s_otp_type_index = -1;
static volatile int s_type_enter_cmd;
static volatile int s_type_enter_on;
static char s_pin_old[73];
static char s_pin_new[73];
static volatile uint8_t s_pin_change_cmd;
static volatile uint8_t s_ready_cmd;
static char s_pin_set_new[73];
static volatile uint8_t s_pin_set_cmd;
static char s_unlock_pin[73];          /* boot unlock PIN from the display */
static volatile uint8_t s_unlock_cmd;
static volatile uint8_t s_lock_cmd;
static char s_ap_pass_new[65];
static volatile uint8_t s_ap_pass_cmd;
static char s_msg[80];
static volatile uint8_t s_msg_dirty;
static uint8_t s_msg_kind; /* 0 legacy "MSG", 'E' error, 'I' info */
static portMUX_TYPE s_msg_lock = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_ble_lock = portMUX_INITIALIZER_UNLOCKED;
static volatile uint8_t s_ble_scan_cmd;
static volatile uint8_t s_ble_connect_cmd;
static volatile uint8_t s_ble_disconnect_cmd;
static volatile uint8_t s_ble_forget_cmd;
static volatile uint8_t s_ble_pair_cmd;
static volatile uint8_t s_ble_pair_accept;
static volatile uint8_t s_ble_passkey_cmd;
static char s_ble_connect_addr[18];
static char s_ble_disconnect_addr[18];
static char s_ble_forget_addr[18];
static uint32_t s_ble_passkey;
static portMUX_TYPE s_secret_lock = portMUX_INITIALIZER_UNLOCKED;

static void process_line(const char *line) {
    display_command_t command;
    if (!display_command_parse(line, &command)) {
        ESP_LOGW(TAG, "discarding invalid display command");
        return;
    }
    switch (command.type) {
    case DISPLAY_CMD_WIFI:
        __atomic_store_n(&s_wifi_cmd, command.enabled ? 1 : 0, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_STA_ENABLE:
        __atomic_store_n(&s_sta_cmd, command.enabled ? 1 : 0, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_BLE:
        __atomic_store_n(&s_ble_cmd, command.enabled ? 1 : 0, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_REFRESH:
        __atomic_store_n(&s_refresh_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_WIFI_SCAN:
        __atomic_store_n(&s_wifi_scan_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_WIFI_DISCONNECT:
        __atomic_store_n(&s_wifi_disconnect_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_WIFI_CONNECT: {
        bool queued = false;
        portENTER_CRITICAL(&s_connect_lock);
        if (!s_wifi_connect_cmd) {
            memset(&s_connect_cfg, 0, sizeof(s_connect_cfg));
            memcpy(s_connect_cfg.ssid, command.ssid, sizeof(s_connect_cfg.ssid));
            memcpy(s_connect_cfg.password, command.password, sizeof(s_connect_cfg.password));
            memcpy(s_connect_cfg.identity, command.identity, sizeof(s_connect_cfg.identity));
            memcpy(s_connect_cfg.username, command.username, sizeof(s_connect_cfg.username));
            memcpy(s_connect_cfg.anonymous, command.anonymous, sizeof(s_connect_cfg.anonymous));
            s_connect_cfg.authmode = command.authmode;
            s_connect_cfg.eap = command.eap;
            s_connect_cfg.phase2 = command.phase2;
            s_connect_cfg.hidden = command.hidden;
            s_connect_cfg.enterprise = command.enterprise;
            s_connect_cfg.validate_ca = command.validate_ca;
            s_wifi_connect_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_connect_lock);
        if (!queued) ESP_LOGW(TAG, "Wi-Fi connection command already pending");
        break;
    }
    case DISPLAY_CMD_WIFI_FORGET:
        portENTER_CRITICAL(&s_connect_lock);
        if (!s_wifi_forget_cmd) {
            memset(s_wifi_forget_ssid, 0, sizeof(s_wifi_forget_ssid));
            strncpy(s_wifi_forget_ssid, command.ssid, sizeof(s_wifi_forget_ssid) - 1);
            s_wifi_forget_cmd = 1;
        }
        portEXIT_CRITICAL(&s_connect_lock);
        break;
    case DISPLAY_CMD_BLE_SCAN:
        __atomic_store_n(&s_ble_scan_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_BLE_CONNECT:
        portENTER_CRITICAL(&s_ble_lock);
        if (!s_ble_connect_cmd) {
            memset(s_ble_connect_addr, 0, sizeof(s_ble_connect_addr));
            strncpy(s_ble_connect_addr, command.addr, sizeof(s_ble_connect_addr) - 1);
            s_ble_connect_cmd = 1;
        }
        portEXIT_CRITICAL(&s_ble_lock);
        break;
    case DISPLAY_CMD_BLE_DISCONNECT:
        portENTER_CRITICAL(&s_ble_lock);
        if (!s_ble_disconnect_cmd) {
            memset(s_ble_disconnect_addr, 0, sizeof(s_ble_disconnect_addr));
            strncpy(s_ble_disconnect_addr, command.addr, sizeof(s_ble_disconnect_addr) - 1);
            s_ble_disconnect_cmd = 1;
        }
        portEXIT_CRITICAL(&s_ble_lock);
        break;
    case DISPLAY_CMD_BLE_FORGET:
        portENTER_CRITICAL(&s_ble_lock);
        if (!s_ble_forget_cmd) {
            memset(s_ble_forget_addr, 0, sizeof(s_ble_forget_addr));
            strncpy(s_ble_forget_addr, command.addr, sizeof(s_ble_forget_addr) - 1);
            s_ble_forget_cmd = 1;
        }
        portEXIT_CRITICAL(&s_ble_lock);
        break;
    case DISPLAY_CMD_BLE_PAIR:
        portENTER_CRITICAL(&s_ble_lock);
        s_ble_pair_accept = command.enabled ? 1 : 0;
        s_ble_pair_cmd = 1;
        portEXIT_CRITICAL(&s_ble_lock);
        break;
    case DISPLAY_CMD_BLE_PASSKEY:
        portENTER_CRITICAL(&s_ble_lock);
        s_ble_passkey = command.passkey;
        s_ble_passkey_cmd = 1;
        portEXIT_CRITICAL(&s_ble_lock);
        break;
    case DISPLAY_CMD_APPROVE:
        __atomic_store_n(&s_approval_nonce, command.nonce, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_REJECT:
        __atomic_store_n(&s_rejection_nonce, command.nonce, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_TOTP_ADD: {
        bool queued = false;
        portENTER_CRITICAL(&s_secret_lock);
        if (!s_totp_add_cmd) {
            memcpy(s_totp_name, command.name, sizeof(s_totp_name));
            memcpy(s_totp_issuer, command.issuer, sizeof(s_totp_issuer));
            memcpy(s_totp_account, command.account, sizeof(s_totp_account));
            memcpy(s_totp_secret, command.secret, sizeof(s_totp_secret));
            s_totp_kind = command.kind;
            s_totp_digits = command.digits;
            s_totp_period = command.period;
            s_totp_counter = command.counter;
            s_totp_add_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_secret_lock);
        if (!queued) ESP_LOGW(TAG, "TOTP add already pending");
        break;
    }
    case DISPLAY_CMD_TOTP_DEL:
        __atomic_store_n(&s_totp_del_index, command.index, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_OTP_TYPE:
        __atomic_store_n(&s_otp_type_index, command.index, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_TYPE_ENTER:
        s_type_enter_on = command.enabled ? 1 : 0;
        __atomic_store_n(&s_type_enter_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_PIN_SET: {
        bool queued = false;
        portENTER_CRITICAL(&s_secret_lock);
        if (!s_pin_set_cmd) {
            memcpy(s_pin_set_new, command.pin_new, sizeof(s_pin_set_new));
            s_pin_set_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_secret_lock);
        if (!queued) ESP_LOGW(TAG, "PIN set already pending");
        break;
    }
    case DISPLAY_CMD_AP_PASS: {
        bool queued = false;
        portENTER_CRITICAL(&s_secret_lock);
        if (!s_ap_pass_cmd) {
            memcpy(s_ap_pass_new, command.password, sizeof(s_ap_pass_new));
            s_ap_pass_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_secret_lock);
        if (!queued) ESP_LOGW(TAG, "SoftAP password already pending");
        break;
    }
    case DISPLAY_CMD_READY:
        __atomic_store_n(&s_ready_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_UNLOCK: {
        bool queued = false;
        portENTER_CRITICAL(&s_secret_lock);
        if (!s_unlock_cmd) {
            memcpy(s_unlock_pin, command.pin_new, sizeof(s_unlock_pin));
            s_unlock_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_secret_lock);
        if (!queued) ESP_LOGW(TAG, "unlock already pending");
        break;
    }
    case DISPLAY_CMD_LOCK:
        __atomic_store_n(&s_lock_cmd, 1, __ATOMIC_RELEASE);
        break;
    case DISPLAY_CMD_PIN_CHANGE: {
        bool queued = false;
        portENTER_CRITICAL(&s_secret_lock);
        if (!s_pin_change_cmd) {
            memcpy(s_pin_old, command.pin_old, sizeof(s_pin_old));
            memcpy(s_pin_new, command.pin_new, sizeof(s_pin_new));
            s_pin_change_cmd = 1;
            queued = true;
        }
        portEXIT_CRITICAL(&s_secret_lock);
        if (!queued) ESP_LOGW(TAG, "PIN change already pending");
        break;
    }
    }
    volatile char *secret = command.password;
    for (size_t i = 0; i < sizeof(command.password); ++i) secret[i] = '\0';
    secret = command.secret;
    for (size_t i = 0; i < sizeof(command.secret); ++i) secret[i] = '\0';
    secret = command.pin_old;
    for (size_t i = 0; i < sizeof(command.pin_old); ++i) secret[i] = '\0';
    secret = command.pin_new;
    for (size_t i = 0; i < sizeof(command.pin_new); ++i) secret[i] = '\0';
}

static void link_task(void *arg) {
    (void)arg;
    uint8_t chunk[128];
    uint32_t last_sent = 0;
    bool dropping = false;
    for (;;) {
        int n = uart_read_bytes(LINK_UART, chunk, sizeof(chunk), pdMS_TO_TICKS(40));
        for (int i = 0; i < n; ++i) {
            char c = (char)chunk[i];
            if (c == '\r') continue;
            if (c == '\n') {
                if (!dropping && s_rx_len) {
                    s_rx[s_rx_len] = '\0';
                    process_line(s_rx);
                    memset(s_rx, 0, s_rx_len);
                }
                s_rx_len = 0;
                dropping = false;
            } else if (!dropping && s_rx_len + 1 < sizeof(s_rx)) {
                s_rx[s_rx_len++] = c;
            } else if (!dropping) {
                memset(s_rx, 0, s_rx_len);
                s_rx_len = 0;
                dropping = true;
                ESP_LOGW(TAG, "discarding oversized command");
            }
        }
        if (n > 0) memset(chunk, 0, (size_t)n);   /* may hold a PIN frame */

        uint8_t led_r, led_g, led_b, led_dirty;
        portENTER_CRITICAL(&s_led_lock);
        led_dirty = s_led_dirty;
        led_r = s_led_r;
        led_g = s_led_g;
        led_b = s_led_b;
        if (led_dirty) s_led_dirty = 0;
        portEXIT_CRITICAL(&s_led_lock);
        if (led_dirty) {
            char line[24];
            int n = snprintf(line, sizeof(line), "LED %u %u %u\n", led_r, led_g, led_b);
            if (n > 0 && uart_write_bytes(LINK_UART, line, (size_t)n) != n)
                ESP_LOGW(TAG, "LED write failed");
        }

        char msg[sizeof(s_msg)];
        uint8_t msg_dirty;
        uint8_t msg_kind = 0;
        portENTER_CRITICAL(&s_msg_lock);
        msg_dirty = s_msg_dirty;
        if (msg_dirty) {
            memcpy(msg, s_msg, sizeof(msg));
            msg_kind = s_msg_kind;
            s_msg_dirty = 0;
        }
        portEXIT_CRITICAL(&s_msg_lock);
        if (msg_dirty) {
            char line[96];
            int n = msg_kind ? snprintf(line, sizeof(line), "MSG%c %s\n", (char)msg_kind, msg)
                             : snprintf(line, sizeof(line), "MSG %s\n", msg);
            if (n > 0 && n < (int)sizeof(line) &&
                uart_write_bytes(LINK_UART, line, (size_t)n) != n)
                ESP_LOGW(TAG, "MSG write failed");
        }

        uint32_t now = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
        uint8_t flush = s_status_flush || (uint32_t)(now - last_sent) >= 750;
        if (flush) {
            status_lock();
            size_t len = s_status_len;
            uint32_t updated = s_status_updated_ms;
            if (len) memcpy(s_tx_status, s_status, len);
            s_status_flush = 0;
            status_unlock();
            /* If the FIDO loop stopped producing status (>3 s), stop resending the
             * cached frame so the display's 3 s link timeout can fire. */
            if (len && (uint32_t)(now - updated) > 3000u) len = 0;
            if (len) {
                /* Status and newline in one write so nothing can interleave. */
                if (len < LINK_STATUS) {
                    s_tx_status[len] = '\n';
                    int written = uart_write_bytes(LINK_UART, s_tx_status, len + 1);
                    if (written == (int)(len + 1)) last_sent = now;
                    else ESP_LOGW(TAG, "status write failed");
                } else {
                    ESP_LOGW(TAG, "status too large");
                }
            }
        }
    }
}

esp_err_t uart_link_init(void) {
    uart_config_t cfg = {
        .baud_rate = LINK_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    s_status = heap_caps_malloc(LINK_STATUS, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_tx_status = heap_caps_malloc(LINK_STATUS, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_status) s_status = heap_caps_malloc(LINK_STATUS, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!s_tx_status) s_tx_status = heap_caps_malloc(LINK_STATUS, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!s_status || !s_tx_status) {
        ESP_LOGE(TAG, "status buffer alloc failed");
        return ESP_ERR_NO_MEM;
    }
    memset(s_status, 0, LINK_STATUS);
    memset(s_tx_status, 0, LINK_STATUS);

    esp_err_t err = uart_driver_install(LINK_UART, LINK_BUFFER, LINK_TX_BUFFER, 0, NULL, 0);
    if (err != ESP_OK) return err;
    err = uart_param_config(LINK_UART, &cfg);
    if (err != ESP_OK) goto fail;
    err = uart_set_pin(LINK_UART, LINK_TX_GPIO, LINK_RX_GPIO,
                       UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    if (err != ESP_OK) goto fail;
    /* 5 KiB (SUR-60): at 4 KiB only ~1 KB was left at the 60 s check. Internal on
     * purpose: PIN frames are parsed on this stack. */
    if (xTaskCreate(link_task, "uart_link", 5120, NULL, 5, NULL) != pdPASS) {
        err = ESP_ERR_NO_MEM;
        goto fail;
    }
    ESP_LOGI(TAG, "link ready TX=GPIO%d RX=GPIO%d @%d", LINK_TX_GPIO, LINK_RX_GPIO, LINK_BAUD);
    return ESP_OK;

fail:
    uart_driver_delete(LINK_UART);
    return err;
}


esp_err_t uart_link_send_led(uint8_t r, uint8_t g, uint8_t b) {
    portENTER_CRITICAL(&s_led_lock);
    if (!s_led_dirty && s_led_r == r && s_led_g == g && s_led_b == b) {
        portEXIT_CRITICAL(&s_led_lock);
        return ESP_OK;
    }
    s_led_r = r;
    s_led_g = g;
    s_led_b = b;
    s_led_dirty = 1;
    portEXIT_CRITICAL(&s_led_lock);
    return ESP_OK;
}

void uart_link_resend_led(void) {
    portENTER_CRITICAL(&s_led_lock);
    s_led_dirty = 1;
    portEXIT_CRITICAL(&s_led_lock);
}

static esp_err_t queue_msg(const char *text, uint8_t kind) {
    if (!text || !text[0]) return ESP_ERR_INVALID_ARG;
    size_t len = strlen(text);
    if (len >= sizeof(s_msg)) return ESP_ERR_INVALID_SIZE;
    portENTER_CRITICAL(&s_msg_lock);
    memcpy(s_msg, text, len + 1);
    s_msg_kind = kind;
    s_msg_dirty = 1;
    portEXIT_CRITICAL(&s_msg_lock);
    return ESP_OK;
}

esp_err_t uart_link_send_msg(const char *text) { return queue_msg(text, 0); }

esp_err_t uart_link_send_notice(const char *text, bool is_error) {
    return queue_msg(text, is_error ? (uint8_t)'E' : (uint8_t)'I');
}

esp_err_t uart_link_reboot_display(void) {
    static const char line[] = "RST FIDOKEY/DISP-REBOOT/A3F91C70\n";
    const int len = (int)(sizeof(line) - 1);
    for (int i = 0; i < 3; ++i) {
        /* With a TX ring, allow a queued status frame (up to the ring size) to drain. */
        (void)uart_wait_tx_done(LINK_UART, pdMS_TO_TICKS(300));
        int written = uart_write_bytes(LINK_UART, line, (size_t)len);
        (void)uart_wait_tx_done(LINK_UART, pdMS_TO_TICKS(300));
        if (written != len) {
            ESP_LOGW(TAG, "display reboot write failed (%d)", written);
        } else {
            ESP_LOGW(TAG, "display reboot command sent (%d/3)", i + 1);
        }
        vTaskDelay(pdMS_TO_TICKS(40));
    }
    return ESP_OK;
}

void uart_link_send_countdown(int n) {
    char line[16];
    int len = snprintf(line, sizeof(line), "CD %d\n", n);
    if (len > 0 && uart_write_bytes(LINK_UART, line, (size_t)len) != len)
        ESP_LOGW(TAG, "countdown write failed");
}

void uart_link_send_ota(int n) {
    char line[16];
    int len = snprintf(line, sizeof(line), "OTA %d\n", n);
    if (len > 0 && uart_write_bytes(LINK_UART, line, (size_t)len) != len)
        ESP_LOGW(TAG, "OTA progress write failed");
}

bool uart_link_take_ready(void) {
    return __atomic_exchange_n(&s_ready_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

bool uart_link_status_pending(void) {
    status_lock();
    bool p = s_status_flush != 0;
    status_unlock();
    return p;
}

esp_err_t uart_link_set_status(const char *json) {
    if (!json) return ESP_ERR_INVALID_ARG;
    size_t len = strlen(json);
    /* Display line reader accepts at most 8190 chars per line (kCapacity 8192). */
    if (len > LINK_STATUS - 2) return ESP_ERR_INVALID_SIZE;
    status_lock();
    memcpy(s_status, json, len);
    s_status_len = len;
    s_status_flush = 1;
    s_status_updated_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
    status_unlock();
    return ESP_OK;
}

bool uart_link_take_approval(uint32_t *nonce) {
    uint32_t n = __atomic_exchange_n(&s_approval_nonce, 0, __ATOMIC_ACQ_REL);
    if (nonce) *nonce = n;
    return n != 0;
}

bool uart_link_take_rejection(uint32_t *nonce) {
    uint32_t n = __atomic_exchange_n(&s_rejection_nonce, 0, __ATOMIC_ACQ_REL);
    if (nonce) *nonce = n;
    return n != 0;
}

bool uart_link_take_wifi(bool *enabled) {
    int8_t value = __atomic_exchange_n(&s_wifi_cmd, -1, __ATOMIC_ACQ_REL);
    if (enabled && value >= 0) *enabled = value != 0;
    return value >= 0;
}

bool uart_link_take_sta(bool *enabled) {
    int8_t value = __atomic_exchange_n(&s_sta_cmd, -1, __ATOMIC_ACQ_REL);
    if (enabled && value >= 0) *enabled = value != 0;
    return value >= 0;
}

bool uart_link_take_refresh(void) {
    return __atomic_exchange_n(&s_refresh_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

bool uart_link_take_wifi_scan(void) {
    return __atomic_exchange_n(&s_wifi_scan_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

bool uart_link_take_wifi_disconnect(void) {
    return __atomic_exchange_n(&s_wifi_disconnect_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

bool uart_link_take_wifi_connect(net_sta_cfg_t *cfg) {
    if (!cfg) return false;
    portENTER_CRITICAL(&s_connect_lock);
    if (!s_wifi_connect_cmd) {
        portEXIT_CRITICAL(&s_connect_lock);
        return false;
    }
    *cfg = s_connect_cfg;
    memset(&s_connect_cfg, 0, sizeof(s_connect_cfg));
    s_wifi_connect_cmd = 0;
    portEXIT_CRITICAL(&s_connect_lock);
    return true;
}

bool uart_link_take_wifi_forget(char *ssid, size_t ssid_size) {
    if (!ssid || ssid_size == 0) return false;
    portENTER_CRITICAL(&s_connect_lock);
    if (!s_wifi_forget_cmd) {
        portEXIT_CRITICAL(&s_connect_lock);
        return false;
    }
    strncpy(ssid, s_wifi_forget_ssid, ssid_size - 1);
    ssid[ssid_size - 1] = 0;
    memset(s_wifi_forget_ssid, 0, sizeof(s_wifi_forget_ssid));
    s_wifi_forget_cmd = 0;
    portEXIT_CRITICAL(&s_connect_lock);
    return true;
}

bool uart_link_take_ble(bool *enabled) {
    int8_t value = __atomic_exchange_n(&s_ble_cmd, -1, __ATOMIC_ACQ_REL);
    if (enabled && value >= 0) *enabled = value != 0;
    return value >= 0;
}

bool uart_link_take_totp_add(char *name, size_t name_size,
                             char *secret, size_t secret_size,
                             uint8_t *kind, uint8_t *digits, uint16_t *period,
                             uint64_t *counter,
                             char *issuer, size_t issuer_size,
                             char *account, size_t account_size) {
    if (!name || !secret || name_size == 0 || secret_size == 0) return false;
    portENTER_CRITICAL(&s_secret_lock);
    if (!s_totp_add_cmd) {
        portEXIT_CRITICAL(&s_secret_lock);
        return false;
    }
    bool fits = strlen(s_totp_name) < name_size && strlen(s_totp_secret) < secret_size;
    if (issuer && issuer_size && strlen(s_totp_issuer) >= issuer_size) fits = false;
    if (account && account_size && strlen(s_totp_account) >= account_size) fits = false;
    if (fits) {
        strcpy(name, s_totp_name);
        strcpy(secret, s_totp_secret);
        if (kind) *kind = s_totp_kind;
        if (digits) *digits = s_totp_digits;
        if (period) *period = s_totp_period;
        if (counter) *counter = s_totp_counter;
        if (issuer && issuer_size) {
            memset(issuer, 0, issuer_size);
            strncpy(issuer, s_totp_issuer, issuer_size - 1);
        }
        if (account && account_size) {
            memset(account, 0, account_size);
            strncpy(account, s_totp_account, account_size - 1);
        }
    }
    memset(s_totp_name, 0, sizeof(s_totp_name));
    memset(s_totp_issuer, 0, sizeof(s_totp_issuer));
    memset(s_totp_account, 0, sizeof(s_totp_account));
    memset(s_totp_secret, 0, sizeof(s_totp_secret));
    s_totp_add_cmd = 0;
    portEXIT_CRITICAL(&s_secret_lock);
    return fits;
}

bool uart_link_take_otp_type(int *index) {
    int value = __atomic_exchange_n(&s_otp_type_index, -1, __ATOMIC_ACQ_REL);
    if (index && value >= 0) *index = value;
    return value >= 0;
}

bool uart_link_take_type_enter(bool *enabled) {
    if (!__atomic_exchange_n(&s_type_enter_cmd, 0, __ATOMIC_ACQ_REL)) return false;
    if (enabled) *enabled = s_type_enter_on != 0;
    return true;
}

bool uart_link_take_totp_del(int *index) {
    int value = __atomic_exchange_n(&s_totp_del_index, -1, __ATOMIC_ACQ_REL);
    if (index && value >= 0) *index = value;
    return value >= 0;
}

bool uart_link_take_pin_change(char *old_pin, size_t old_size,
                               char *new_pin, size_t new_size) {
    if (!old_pin || !new_pin || old_size == 0 || new_size == 0) return false;
    portENTER_CRITICAL(&s_secret_lock);
    if (!s_pin_change_cmd) {
        portEXIT_CRITICAL(&s_secret_lock);
        return false;
    }
    bool fits = strlen(s_pin_old) < old_size && strlen(s_pin_new) < new_size;
    if (fits) {
        strcpy(old_pin, s_pin_old);
        strcpy(new_pin, s_pin_new);
    }
    memset(s_pin_old, 0, sizeof(s_pin_old));
    memset(s_pin_new, 0, sizeof(s_pin_new));
    s_pin_change_cmd = 0;
    portEXIT_CRITICAL(&s_secret_lock);
    return fits;
}

bool uart_link_take_pin_set(char *new_pin, size_t new_size) {
    if (!new_pin || new_size == 0) return false;
    portENTER_CRITICAL(&s_secret_lock);
    if (!s_pin_set_cmd) {
        portEXIT_CRITICAL(&s_secret_lock);
        return false;
    }
    bool fits = strlen(s_pin_set_new) < new_size;
    if (fits) strcpy(new_pin, s_pin_set_new);
    memset(s_pin_set_new, 0, sizeof(s_pin_set_new));
    s_pin_set_cmd = 0;
    portEXIT_CRITICAL(&s_secret_lock);
    return fits;
}

bool uart_link_take_unlock(char *pin, size_t pin_size) {
    if (!pin || pin_size == 0) return false;
    portENTER_CRITICAL(&s_secret_lock);
    if (!s_unlock_cmd) {
        portEXIT_CRITICAL(&s_secret_lock);
        return false;
    }
    bool fits = strlen(s_unlock_pin) < pin_size;
    if (fits) strcpy(pin, s_unlock_pin);
    memset(s_unlock_pin, 0, sizeof(s_unlock_pin));
    s_unlock_cmd = 0;
    portEXIT_CRITICAL(&s_secret_lock);
    return fits;
}

bool uart_link_take_lock(void) {
    return __atomic_exchange_n(&s_lock_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

bool uart_link_take_ap_pass(char *pass, size_t pass_size) {
    if (!pass || pass_size == 0) return false;
    portENTER_CRITICAL(&s_secret_lock);
    if (!s_ap_pass_cmd) {
        portEXIT_CRITICAL(&s_secret_lock);
        return false;
    }
    bool fits = strlen(s_ap_pass_new) < pass_size;
    if (fits) strcpy(pass, s_ap_pass_new);
    memset(s_ap_pass_new, 0, sizeof(s_ap_pass_new));
    s_ap_pass_cmd = 0;
    portEXIT_CRITICAL(&s_secret_lock);
    return fits;
}

bool uart_link_take_ble_scan(void) {
    return __atomic_exchange_n(&s_ble_scan_cmd, 0, __ATOMIC_ACQ_REL) != 0;
}

static bool take_addr_cmd(volatile uint8_t *flag, char *stored, char *out, size_t out_size) {
    if (!out || out_size == 0) return false;
    portENTER_CRITICAL(&s_ble_lock);
    if (!*flag) {
        portEXIT_CRITICAL(&s_ble_lock);
        return false;
    }
    bool fits = strlen(stored) < out_size;
    if (fits) strcpy(out, stored);
    memset(stored, 0, 18);
    *flag = 0;
    portEXIT_CRITICAL(&s_ble_lock);
    return fits;
}

bool uart_link_take_ble_connect(char *addr, size_t addr_size) {
    return take_addr_cmd(&s_ble_connect_cmd, s_ble_connect_addr, addr, addr_size);
}

bool uart_link_take_ble_disconnect(char *addr, size_t addr_size) {
    return take_addr_cmd(&s_ble_disconnect_cmd, s_ble_disconnect_addr, addr, addr_size);
}

bool uart_link_take_ble_forget(char *addr, size_t addr_size) {
    return take_addr_cmd(&s_ble_forget_cmd, s_ble_forget_addr, addr, addr_size);
}

bool uart_link_take_ble_pair(bool *accept) {
    portENTER_CRITICAL(&s_ble_lock);
    if (!s_ble_pair_cmd) {
        portEXIT_CRITICAL(&s_ble_lock);
        return false;
    }
    if (accept) *accept = s_ble_pair_accept != 0;
    s_ble_pair_cmd = 0;
    s_ble_pair_accept = 0;
    portEXIT_CRITICAL(&s_ble_lock);
    return true;
}

bool uart_link_take_ble_passkey(uint32_t *passkey) {
    portENTER_CRITICAL(&s_ble_lock);
    if (!s_ble_passkey_cmd) {
        portEXIT_CRITICAL(&s_ble_lock);
        return false;
    }
    if (passkey) *passkey = s_ble_passkey;
    s_ble_passkey = 0;
    s_ble_passkey_cmd = 0;
    portEXIT_CRITICAL(&s_ble_lock);
    return true;
}
