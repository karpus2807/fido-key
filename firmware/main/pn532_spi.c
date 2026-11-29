/*
 * Minimal PN532 SPI GetFirmwareVersion probe (Adafruit/NXP framing).
 */
#include "pn532_spi.h"

#include <string.h>
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "pn532_spi";

#define PN532_SPI_STATREAD  0x02
#define PN532_SPI_DATAWRITE 0x01
#define PN532_SPI_DATAREAD  0x03
#define PN532_SPI_READY     0x01
#define PN532_CMD_GETFW     0x02

static spi_device_handle_t s_dev;
static bool s_ok;
static int s_ss = -1;

static void ss_low(void) {
    if (s_ss >= 0) gpio_set_level(s_ss, 0);
}

static void ss_high(void) {
    if (s_ss >= 0) gpio_set_level(s_ss, 1);
}

static esp_err_t xfer(const uint8_t *tx, uint8_t *rx, size_t n) {
    uint8_t discard[64];
    if (n > sizeof(discard)) return ESP_ERR_INVALID_SIZE;
    spi_transaction_t t = {
        .length = n * 8,
        .tx_buffer = tx,
        .rx_buffer = rx ? rx : discard,
    };
    return spi_device_transmit(s_dev, &t);
}

esp_err_t pn532_spi_init(const pn532_spi_cfg_t *cfg) {
    if (!cfg) return ESP_ERR_INVALID_ARG;
    pn532_spi_deinit();

    s_ss = cfg->ss_gpio;
    gpio_config_t gc = {
        .pin_bit_mask = 1ULL << s_ss,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&gc), TAG, "ss gpio");
    ss_high();

    spi_bus_config_t bus = {
        .mosi_io_num = cfg->mosi_gpio,
        .miso_io_num = cfg->miso_gpio,
        .sclk_io_num = cfg->sck_gpio,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 64,
    };
    int hz = cfg->hz > 0 ? cfg->hz : 100000;
    ESP_RETURN_ON_ERROR(spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_DISABLED), TAG, "bus");

    spi_device_interface_config_t dev = {
        .clock_speed_hz = hz,
        .mode = 0,
        .spics_io_num = -1,
        .queue_size = 1,
        .flags = cfg->lsb_first ? SPI_DEVICE_BIT_LSBFIRST : 0,
    };
    esp_err_t err = spi_bus_add_device(SPI2_HOST, &dev, &s_dev);
    if (err != ESP_OK) {
        spi_bus_free(SPI2_HOST);
        return err;
    }
    s_ok = true;
    ESP_LOGI(TAG, "SPI SCK=%d MOSI=%d MISO=%d SS=%d @%dHz (%s)",
             cfg->sck_gpio, cfg->mosi_gpio, cfg->miso_gpio, cfg->ss_gpio, hz,
             cfg->lsb_first ? "LSB" : "MSB");
    return ESP_OK;
}

void pn532_spi_deinit(void) {
    if (s_ok) {
        spi_bus_remove_device(s_dev);
        s_dev = NULL;
        spi_bus_free(SPI2_HOST);
        ss_high();
        s_ok = false;
    }
}

static uint8_t read_status(void) {
    uint8_t tx[2] = {PN532_SPI_STATREAD, 0x00};
    uint8_t rx[2] = {0};
    ss_low();
    esp_rom_delay_us(5);
    if (xfer(tx, rx, 2) != ESP_OK) {
        ss_high();
        return 0xFF;
    }
    ss_high();
    return rx[1];
}

static bool wait_ready(int timeout_ms) {
    int waited = 0;
    uint8_t last = 0xFF;
    while (waited < timeout_ms) {
        last = read_status();
        /* Exact 0x01 — floating MISO often reads 0xFF and falsely looks "ready". */
        if (last == PN532_SPI_READY) return true;
        vTaskDelay(pdMS_TO_TICKS(10));
        waited += 10;
    }
    ESP_LOGW(TAG, "SPI not ready (last status=0x%02x)", last);
    return false;
}

static bool write_cmd(const uint8_t *cmd, uint8_t cmd_len) {
    uint8_t frame[32];
    size_t n = 0;
    frame[n++] = PN532_SPI_DATAWRITE;
    frame[n++] = 0x00;
    frame[n++] = 0x00;
    frame[n++] = 0xFF;
    uint8_t len = (uint8_t)(cmd_len + 1);
    frame[n++] = len;
    frame[n++] = (uint8_t)(~len + 1);
    frame[n++] = 0xD4;
    uint8_t sum = 0xD4;
    for (uint8_t i = 0; i < cmd_len; i++) {
        frame[n++] = cmd[i];
        sum = (uint8_t)(sum + cmd[i]);
    }
    frame[n++] = (uint8_t)(~sum + 1);
    frame[n++] = 0x00;

    ss_low();
    esp_rom_delay_us(50);
    esp_err_t err = xfer(frame, NULL, n);
    ss_high();
    return err == ESP_OK;
}

static bool read_data(uint8_t *buf, size_t len) {
    uint8_t tx[64];
    uint8_t rx[64];
    if (len + 1 > sizeof(tx)) return false;
    memset(tx, 0, len + 1);
    tx[0] = PN532_SPI_DATAREAD;
    ss_low();
    esp_rom_delay_us(5);
    esp_err_t err = xfer(tx, rx, len + 1);
    ss_high();
    if (err != ESP_OK) return false;
    memcpy(buf, rx + 1, len);
    return true;
}

uint32_t pn532_spi_get_firmware_version(void) {
    if (!s_ok) return 0;

    uint8_t st0 = read_status();
    ESP_LOGI(TAG, "status before cmd = 0x%02x", st0);

    uint8_t cmd = PN532_CMD_GETFW;
    if (!write_cmd(&cmd, 1)) {
        ESP_LOGW(TAG, "SPI write failed");
        return 0;
    }
    if (!wait_ready(800)) return 0;

    uint8_t ack[6] = {0};
    if (!read_data(ack, 6)) return 0;
    static const uint8_t expect[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    if (memcmp(ack, expect, 6) != 0) {
        ESP_LOGW(TAG, "Bad SPI ACK:");
        ESP_LOG_BUFFER_HEX(TAG, ack, 6);
        return 0;
    }

    if (!wait_ready(800)) {
        ESP_LOGW(TAG, "SPI no FW ready");
        return 0;
    }
    uint8_t resp[20] = {0};
    if (!read_data(resp, 13)) return 0;

    int start = -1;
    for (int i = 0; i < 8; i++) {
        if (resp[i] == 0x00 && resp[i + 1] == 0x00 && resp[i + 2] == 0xFF) {
            start = i;
            break;
        }
    }
    if (start < 0 || resp[start + 5] != 0xD5 || resp[start + 6] != 0x03) {
        ESP_LOGW(TAG, "Unexpected SPI FW frame");
        ESP_LOG_BUFFER_HEX(TAG, resp, sizeof(resp));
        return 0;
    }
    return ((uint32_t)resp[start + 7] << 24) |
           ((uint32_t)resp[start + 8] << 16) |
           ((uint32_t)resp[start + 9] << 8) |
           (uint32_t)resp[start + 10];
}
