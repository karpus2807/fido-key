#include "pn532_hsu.h"

#include <string.h>
#include "esp_log.h"
#include "esp_check.h"
#include "esp_timer.h"
#include "driver/uart.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "pn532_hsu";
#define UART_PORT UART_NUM_1
#define BAUD 115200
#define PN532_CMD_GETFW 0x02

static bool s_ok;

esp_err_t pn532_hsu_init(const pn532_hsu_cfg_t *cfg) {
    if (!cfg) return ESP_ERR_INVALID_ARG;
    pn532_hsu_deinit();

    uart_config_t uc = {
        .baud_rate = BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_RETURN_ON_ERROR(uart_driver_install(UART_PORT, 512, 512, 0, NULL, 0), TAG, "install");
    ESP_RETURN_ON_ERROR(uart_param_config(UART_PORT, &uc), TAG, "param");
    ESP_RETURN_ON_ERROR(uart_set_pin(UART_PORT, cfg->tx_gpio, cfg->rx_gpio,
                                     UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE),
                        TAG, "pins");
    uart_flush(UART_PORT);
    s_ok = true;
    ESP_LOGI(TAG, "HSU UART1 TX=GPIO%d RX=GPIO%d @ %d", cfg->tx_gpio, cfg->rx_gpio, BAUD);
    return ESP_OK;
}

void pn532_hsu_deinit(void) {
    if (s_ok) {
        uart_driver_delete(UART_PORT);
        s_ok = false;
    }
}

static bool write_cmd(const uint8_t *cmd, uint8_t cmd_len) {
    uint8_t frame[24];
    uint8_t len = (uint8_t)(cmd_len + 1);
    uint8_t lcs = (uint8_t)(~len + 1);
    size_t n = 0;
    frame[n++] = 0x00;
    frame[n++] = 0x00;
    frame[n++] = 0xFF;
    frame[n++] = len;
    frame[n++] = lcs;
    frame[n++] = 0xD4;
    uint8_t sum = 0xD4;
    for (uint8_t i = 0; i < cmd_len; i++) {
        frame[n++] = cmd[i];
        sum = (uint8_t)(sum + cmd[i]);
    }
    frame[n++] = (uint8_t)(~sum + 1);
    frame[n++] = 0x00;
    int w = uart_write_bytes(UART_PORT, frame, n);
    return w == (int)n;
}

static int read_exact(uint8_t *buf, int len, int timeout_ms) {
    int got = 0;
    int64_t deadline = esp_timer_get_time() / 1000 + timeout_ms;
    while (got < len) {
        int64_t now = esp_timer_get_time() / 1000;
        if (now >= deadline) break;
        int n = uart_read_bytes(UART_PORT, buf + got, len - got, pdMS_TO_TICKS(20));
        if (n > 0) got += n;
    }
    return got;
}

static void hsu_wakeup(void) {
    /* Elechouse/Adafruit: baud sync preamble before first HSU frame */
    static const uint8_t wake[] = {
        0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    uart_write_bytes(UART_PORT, wake, sizeof(wake));
    uart_wait_tx_done(UART_PORT, pdMS_TO_TICKS(100));
    vTaskDelay(pdMS_TO_TICKS(50));
    uart_flush(UART_PORT);
}

uint32_t pn532_hsu_get_firmware_version(void) {
    if (!s_ok) return 0;
    uart_flush(UART_PORT);
    hsu_wakeup();
    uint8_t cmd = PN532_CMD_GETFW;
    if (!write_cmd(&cmd, 1)) return 0;

    uint8_t ack[6] = {0};
    if (read_exact(ack, 6, 500) != 6) {
        ESP_LOGW(TAG, "No ACK (%02x %02x %02x ...)", ack[0], ack[1], ack[2]);
        return 0;
    }
    static const uint8_t expect[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    if (memcmp(ack, expect, 6) != 0) {
        ESP_LOGW(TAG, "Bad ACK");
        ESP_LOG_BUFFER_HEX(TAG, ack, 6);
        return 0;
    }

    uint8_t resp[16] = {0};
    if (read_exact(resp, 13, 500) < 12) {
        ESP_LOGW(TAG, "Short FW response");
        return 0;
    }
    /* 00 00 FF 06 FA D5 03 IC VER REV SUP ... */
    int start = -1;
    for (int i = 0; i < 8; i++) {
        if (resp[i] == 0x00 && resp[i + 1] == 0x00 && resp[i + 2] == 0xFF) {
            start = i;
            break;
        }
    }
    if (start < 0 || resp[start + 5] != 0xD5 || resp[start + 6] != 0x03) {
        ESP_LOGW(TAG, "Unexpected FW frame");
        ESP_LOG_BUFFER_HEX(TAG, resp, sizeof(resp));
        return 0;
    }
    return ((uint32_t)resp[start + 7] << 24) |
           ((uint32_t)resp[start + 8] << 16) |
           ((uint32_t)resp[start + 9] << 8) |
           (uint32_t)resp[start + 10];
}
