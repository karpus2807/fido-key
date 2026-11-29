/*
 * Minimal PN532 I2C bring-up for Fidokey Phase 2.
 * Protocol framing follows NXP PN532 user manual + Adafruit I2C conventions.
 * Generous SCL stretch timeout — PN532 clock-stretches on ESP-IDF.
 */
#include "pn532_i2c.h"

#include <string.h>
#include "esp_log.h"
#include "esp_check.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/i2c_master.h"
#include "driver/gpio.h"

static const char *TAG = "pn532";

#define PN532_I2C_ADDR          0x24
#define PN532_PREAMBLE          0x00
#define PN532_STARTCODE1        0x00
#define PN532_STARTCODE2        0xFF
#define PN532_HOSTTOPN532       0xD4
#define PN532_PN532TOHOST       0xD5
#define PN532_POSTAMBLE         0x00
#define PN532_CMD_GETFW         0x02

#define I2C_TIMEOUT_MS          2000
#define READY_POLL_MS           5
#define READY_TIMEOUT_MS        5000

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static bool s_ok;
static uint32_t s_clk_hz = 25000;
static uint8_t s_addr = PN532_I2C_ADDR;

static esp_err_t i2c_write(const uint8_t *data, size_t len) {
    return i2c_master_transmit(s_dev, data, len, I2C_TIMEOUT_MS);
}

static esp_err_t i2c_read(uint8_t *data, size_t len) {
    return i2c_master_receive(s_dev, data, len, I2C_TIMEOUT_MS);
}

static bool wait_ready(void) {
    uint8_t st = 0;
    const int max_tries = READY_TIMEOUT_MS / READY_POLL_MS;
    for (int i = 0; i < max_tries; i++) {
        if (i2c_read(&st, 1) == ESP_OK && (st & 0x01)) {
            return true;
        }
        vTaskDelay(pdMS_TO_TICKS(READY_POLL_MS));
    }
    ESP_LOGW(TAG, "PN532 ready timeout");
    return false;
}

static bool read_ack(void) {
    /* I2C: leading RDY status byte then 6-byte ACK frame */
    uint8_t buf[7] = {0};
    if (!wait_ready()) return false;
    if (i2c_read(buf, sizeof(buf)) != ESP_OK) return false;
    /* buf[0] is status again on some clones; accept either layout */
    const uint8_t *ack = buf;
    if (buf[0] == 0x01 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0xFF) {
        ack = buf + 1;
    }
    static const uint8_t expect[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    if (memcmp(ack, expect, 6) != 0) {
        ESP_LOGW(TAG, "Bad ACK: %02x %02x %02x %02x %02x %02x %02x",
                 buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6]);
        return false;
    }
    return true;
}

static bool send_command(const uint8_t *cmd, uint8_t cmd_len) {
    /* Frame: 00 00 FF LEN LCS D4 PD... DCS 00 */
    uint8_t frame[8 + 16];
    if (cmd_len == 0 || cmd_len > 16) return false;
    uint8_t len = (uint8_t)(cmd_len + 1); /* + TFI */
    uint8_t lcs = (uint8_t)(~len + 1);
    size_t n = 0;
    frame[n++] = PN532_PREAMBLE;
    frame[n++] = PN532_STARTCODE1;
    frame[n++] = PN532_STARTCODE2;
    frame[n++] = len;
    frame[n++] = lcs;
    frame[n++] = PN532_HOSTTOPN532;
    uint8_t sum = PN532_HOSTTOPN532;
    for (uint8_t i = 0; i < cmd_len; i++) {
        frame[n++] = cmd[i];
        sum = (uint8_t)(sum + cmd[i]);
    }
    frame[n++] = (uint8_t)(~sum + 1);
    frame[n++] = PN532_POSTAMBLE;

    if (i2c_write(frame, n) != ESP_OK) {
        ESP_LOGW(TAG, "I2C write failed");
        return false;
    }
    return read_ack();
}

esp_err_t pn532_i2c_init(const pn532_i2c_cfg_t *cfg) {
    if (!cfg) return ESP_ERR_INVALID_ARG;
    if (s_bus) pn532_i2c_deinit();

    i2c_port_t port = (cfg->i2c_port == I2C_NUM_0) ? I2C_NUM_0 : I2C_NUM_1;
    i2c_master_bus_config_t bus_cfg = {
        .i2c_port = port,
        .sda_io_num = cfg->sda_gpio,
        .scl_io_num = cfg->scl_gpio,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    ESP_RETURN_ON_ERROR(i2c_new_master_bus(&bus_cfg, &s_bus), TAG, "bus");

    uint8_t addr = cfg->addr;
    if (addr == 0) {
        if (i2c_master_probe(s_bus, 0x24, 100) == ESP_OK) addr = 0x24;
        else if (i2c_master_probe(s_bus, 0x28, 100) == ESP_OK) addr = 0x28;
        else addr = PN532_I2C_ADDR; /* still bind; scan may find later */
    }

    s_clk_hz = cfg->clk_hz ? cfg->clk_hz : 25000;
    i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = addr,
        .scl_speed_hz = s_clk_hz,
        .scl_wait_us = 200000, /* PN532 heavy clock stretch */
    };
    esp_err_t err = i2c_master_bus_add_device(s_bus, &dev_cfg, &s_dev);
    if (err != ESP_OK) {
        i2c_del_master_bus(s_bus);
        s_bus = NULL;
        return err;
    }
    s_addr = addr;
    s_ok = true;
    ESP_LOGI(TAG, "I2C ready SDA=%d SCL=%d addr=0x%02x @ %lu Hz",
             cfg->sda_gpio, cfg->scl_gpio, addr, (unsigned long)s_clk_hz);
    return ESP_OK;
}

esp_err_t pn532_i2c_set_addr(uint8_t addr) {
    if (!s_bus || !addr) return ESP_ERR_INVALID_STATE;
    if (s_dev) {
        i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }
    i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = addr,
        .scl_speed_hz = s_clk_hz,
        .scl_wait_us = 200000,
    };
    esp_err_t err = i2c_master_bus_add_device(s_bus, &dev_cfg, &s_dev);
    if (err != ESP_OK) {
        s_ok = false;
        return err;
    }
    s_addr = addr;
    s_ok = true;
    ESP_LOGI(TAG, "I2C rebound addr=0x%02x", addr);
    return ESP_OK;
}

void pn532_i2c_deinit(void) {
    if (s_dev) {
        i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }
    if (s_bus) {
        i2c_del_master_bus(s_bus);
        s_bus = NULL;
    }
    s_ok = false;
}

bool pn532_i2c_ready(void) {
    return s_ok;
}

esp_err_t pn532_i2c_read_reg(uint8_t reg, uint8_t *val) {
    if (!s_ok || !s_dev || !val) return ESP_ERR_INVALID_STATE;
    esp_err_t e = i2c_master_transmit(s_dev, &reg, 1, I2C_TIMEOUT_MS);
    if (e != ESP_OK) return e;
    return i2c_master_receive(s_dev, val, 1, I2C_TIMEOUT_MS);
}

bool pn532_i2c_probe_addr(uint8_t addr) {
    if (!s_bus || addr < 0x08 || addr > 0x77) return false;
    return i2c_master_probe(s_bus, addr, 100) == ESP_OK;
}

int pn532_i2c_scan(void) {
    if (!s_bus) return 0;
    int found = 0;
    /* Only NFC-relevant addrs — probing random addrs can wedge PN532 stretch. */
    static const uint8_t addrs[] = {0x24, 0x28};
    ESP_LOGI(TAG, "I2C quick probe...");
    for (size_t i = 0; i < sizeof(addrs); i++) {
        if (pn532_i2c_probe_addr(addrs[i])) {
            ESP_LOGI(TAG, "  found 0x%02x", addrs[i]);
            found++;
        } else {
            ESP_LOGI(TAG, "  miss  0x%02x", addrs[i]);
        }
    }
    if (!found) ESP_LOGW(TAG, "  no devices ACK'd");
    return found;
}

int pn532_i2c_scan_full(void) {
    if (!s_bus) return 0;
    int found = 0;
    ESP_LOGI(TAG, "I2C FULL scan 0x08..0x77...");
    for (uint16_t addr = 0x08; addr < 0x78; addr++) {
        if ((addr & 0x07) == 0) {
            vTaskDelay(pdMS_TO_TICKS(1)); /* WDT-friendly */
        }
        if (i2c_master_probe(s_bus, addr, 30) == ESP_OK) {
            ESP_LOGI(TAG, "  ACK at 0x%02x", addr);
            found++;
        }
    }
    ESP_LOGI(TAG, "FULL scan done, %d device(s)", found);
    return found;
}

void pn532_pulse_rst(int rst_gpio) {
    if (rst_gpio < 0) return;
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << rst_gpio,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    if (gpio_config(&io) != ESP_OK) return;
    ESP_LOGI(TAG, "RST pulse on GPIO%d (active low)", rst_gpio);
    gpio_set_level((gpio_num_t)rst_gpio, 0);
    vTaskDelay(pdMS_TO_TICKS(20));
    gpio_set_level((gpio_num_t)rst_gpio, 1);
    vTaskDelay(pdMS_TO_TICKS(100));
}

static void pn532_wake(void) {
    /* Long SAM-style wake: several 0x55 then zeros (Elechouse / Adafruit). */
    uint8_t wake[] = {0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    (void)i2c_write(wake, sizeof(wake));
    vTaskDelay(pdMS_TO_TICKS(50));
}

uint32_t pn532_get_firmware_version(void) {
    if (!s_ok) return 0;
    pn532_wake();

    uint8_t cmd = PN532_CMD_GETFW;
    if (!send_command(&cmd, 1)) {
        ESP_LOGW(TAG, "GetFW: no ACK (addr=0x%02x)", s_addr);
        return 0;
    }

    /* Response: RDY + 00 00 FF 06 FA D5 03 IC VER REV SUP DCS 00 */
    uint8_t buf[24] = {0};
    if (!wait_ready()) {
        ESP_LOGW(TAG, "GetFW: ready timeout (addr=0x%02x)", s_addr);
        return 0;
    }
    if (i2c_read(buf, sizeof(buf)) != ESP_OK) return 0;

    int off = 0;
    if (buf[0] == 0x01) off = 1;
    int start = -1;
    for (int i = off; i + 6 < (int)sizeof(buf); i++) {
        if (buf[i] == 0x00 && buf[i + 1] == 0x00 && buf[i + 2] == 0xFF) {
            start = i;
            break;
        }
    }
    if (start < 0) {
        ESP_LOGW(TAG, "GetFW: no PN532 frame (addr=0x%02x) — maybe not PN532", s_addr);
        ESP_LOG_BUFFER_HEX(TAG, buf, sizeof(buf));
        return 0;
    }
    uint8_t len = buf[start + 3];
    if (len < 6) {
        ESP_LOGW(TAG, "GetFW: Unexpected LEN=%u", len);
        ESP_LOG_BUFFER_HEX(TAG, buf, sizeof(buf));
        return 0;
    }
    int data = start + 5;
    if (buf[data] != PN532_PN532TOHOST || buf[data + 1] != (PN532_CMD_GETFW + 1)) {
        ESP_LOGW(TAG, "GetFW: bad TFI/cmd %02x %02x (not PN532 protocol?)",
                 buf[data], buf[data + 1]);
        ESP_LOG_BUFFER_HEX(TAG, buf, sizeof(buf));
        return 0;
    }
    uint32_t ver = ((uint32_t)buf[data + 2] << 24) |
                   ((uint32_t)buf[data + 3] << 16) |
                   ((uint32_t)buf[data + 4] << 8) |
                   (uint32_t)buf[data + 5];
    return ver;
}
