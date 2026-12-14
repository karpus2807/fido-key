#include "atecc.h"

#include <stdio.h>
#include <string.h>

#include "cryptoauthlib.h"
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "i2c_bus.h"

/*
 * Custom cryptoauthlib HAL over a shared I2C master bus (I2C1 = SDA8/SCL9 is tried first,
 * then I2C0 = SDA21/SCL47; DS3231 / MAX17043 live on them too), so the stock esp32 HAL never
 * creates a second driver. Every transaction takes the per-bus lock from i2c_bus.c and the
 * whole detection holds the ATECC lock, so i2cscan / battery / RTC polling cannot interleave.
 * STRICTLY READ-ONLY: only Info, Read (serial / lock bytes) and Random with
 * no seed update. No lock, write, genkey, privwrite or update_extra calls.
 */

static const char *TAG = "atecc";
#define ATECC_ADDR 0x60

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static bool s_ok;
static const char *s_bus_name = "none";
#define BUS_LOCK_MS 500

static ATCA_STATUS hal_tx(const uint8_t *buf, size_t n) {
    if (!i2c_bus_lock(s_bus, BUS_LOCK_MS)) return ATCA_COMM_FAIL;
    esp_err_t e = i2c_master_transmit(s_dev, buf, n, 100);
    i2c_bus_unlock(s_bus);
    return e == ESP_OK ? ATCA_SUCCESS : ATCA_COMM_FAIL;
}

/* Wake: SDA low > 60 us (general-call at 100 kHz), wait tWHI, expect 04 11 33 43. */
static ATCA_STATUS hal_wake_once(void) {
    uint8_t r[4] = {0};
    return i2c_bus_atecc_wake(s_bus, s_dev, r, NULL) == ESP_OK ? ATCA_SUCCESS : ATCA_WAKE_FAILED;
}

static ATCA_STATUS hal_wake(void *iface) {
    (void)iface;
    if (hal_wake_once() == ATCA_SUCCESS) return ATCA_SUCCESS;
    /* Already awake with a stale buffer: idle it, then wake again. */
    const uint8_t idle = 0x02;
    (void)hal_tx(&idle, 1);
    {
        TickType_t d = pdMS_TO_TICKS(2);
        vTaskDelay(d ? d : 1); /* never a zero-tick delay at 100 Hz */
    }
    return hal_wake_once();
}

static ATCA_STATUS hal_idle(void *iface) {
    (void)iface;
    const uint8_t idle = 0x02;
    return hal_tx(&idle, 1);
}

static ATCA_STATUS hal_sleep(void *iface) {
    (void)iface;
    const uint8_t sleep = 0x01;
    return hal_tx(&sleep, 1);
}

static ATCA_STATUS hal_init(void *hal, void *cfg) {
    (void)hal;
    (void)cfg;
    return s_dev ? ATCA_SUCCESS : ATCA_COMM_FAIL;
}

static ATCA_STATUS hal_post_init(void *iface) {
    (void)iface;
    return ATCA_SUCCESS;
}

static ATCA_STATUS hal_send(void *iface, uint8_t word_address, uint8_t *txdata, int txlength) {
    /* calib only "wakes" real I2C ifaces, so wake here before every command packet. */
    if (word_address == 0x03) {
        ATCA_STATUS w = hal_wake(iface);
        if (w != ATCA_SUCCESS) return w;
    }
    i2c_master_transmit_multi_buffer_info_t bufs[2] = {
        {.write_buffer = &word_address, .buffer_size = 1},
        {.write_buffer = txdata, .buffer_size = (txdata && txlength > 0) ? (size_t)txlength : 0},
    };
    if (!i2c_bus_lock(s_bus, BUS_LOCK_MS)) return ATCA_COMM_FAIL;
    esp_err_t e = i2c_master_multi_buffer_transmit(s_dev, bufs, bufs[1].buffer_size ? 2 : 1, 100);
    i2c_bus_unlock(s_bus);
    return e == ESP_OK ? ATCA_SUCCESS : ATCA_COMM_FAIL;
}

static ATCA_STATUS hal_receive(void *iface, uint8_t word_address, uint8_t *rxdata, uint16_t *rxlength) {
    (void)iface;
    (void)word_address;
    if (!rxdata || !rxlength || !*rxlength) return ATCA_BAD_PARAM;
    if (!i2c_bus_lock(s_bus, BUS_LOCK_MS)) return ATCA_COMM_FAIL;
    esp_err_t re = i2c_master_receive(s_dev, rxdata, *rxlength, 100);
    i2c_bus_unlock(s_bus);
    if (re != ESP_OK) return ATCA_COMM_FAIL;
    /* ACK check is off (busy chip NACKs while executing): 0xFF length = not ready yet. */
    if (*rxlength == 1 && rxdata[0] == 0xFF) return ATCA_RX_NO_RESPONSE;
    return ATCA_SUCCESS;
}

static ATCA_STATUS hal_release(void *hal_data) {
    (void)hal_data;
    return ATCA_SUCCESS;
}

/* Random with RANDOM_NO_SEED_UPDATE: atcab_random() uses seed-update mode,
 * which may refresh the RNG seed in EEPROM. This variant writes nothing. */
static ATCA_STATUS random_no_seed_update(uint8_t *out32) {
    ATCAPacket *packet = calib_packet_alloc();
    if (!packet) return ATCA_ALLOC_FAILURE;
    memset(packet, 0, sizeof(*packet));
    packet->param1 = RANDOM_NO_SEED_UPDATE;
    packet->param2 = 0x0000;
    ATCADevice dev = atcab_get_device();
    ATCA_STATUS st = atRandom(atcab_get_device_type_ext(dev), packet);
    if (st == ATCA_SUCCESS) st = atca_execute_command(packet, dev);
    if (st == ATCA_SUCCESS && packet->data[ATCA_COUNT_IDX] != RANDOM_RSP_SIZE) st = ATCA_RX_FAIL;
    if (st == ATCA_SUCCESS) memcpy(out32, &packet->data[ATCA_RSP_DATA_IDX], RANDOM_NUM_SIZE);
    calib_packet_free(packet);
    return st;
}

bool atecc_ready(void) { return s_ok; }
const char *atecc_bus_name(void) { return s_ok ? s_bus_name : "none"; }

/* Wake attempt on one bus with an ACK-checked temporary device so the log says exactly what
 * happened. Returns true (and binds s_bus/s_dev) when a real ATECC answered 04 11 33 43. */
static bool try_bus(i2c_master_bus_handle_t bus, const char *name) {
    if (!bus) {
        ESP_LOGW(TAG, "%s: bus not available, skipped", name);
        return false;
    }
    uint8_t r[4] = {0};
    esp_err_t rx = ESP_OK, w = ESP_FAIL;
    for (int attempt = 0; attempt < 2 && w != ESP_OK; attempt++) {
        if (attempt) vTaskDelay(pdMS_TO_TICKS(30));
        w = i2c_bus_atecc_wake(bus, NULL, r, &rx);
    }
    if (w != ESP_OK) {
        if (w == ESP_ERR_INVALID_RESPONSE)
            ESP_LOGW(TAG, "%s: 0x%02x answered the wake with %02X %02X %02X %02X (expected 04 11 33 43)",
                     name, ATECC_ADDR, r[0], r[1], r[2], r[3]);
        else
            ESP_LOGW(TAG, "%s: no wake response from 0x%02x (wake pulse sent, tWHI waited, read -> %s)",
                     name, ATECC_ADDR, esp_err_to_name(rx));
        return false;
    }
    ESP_LOGI(TAG, "%s: wake OK, status packet %02X %02X %02X %02X", name, r[0], r[1], r[2], r[3]);
    if (s_dev) {
        (void)i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }
    i2c_device_config_t dev = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = ATECC_ADDR,
        .scl_speed_hz = 100000,
        .flags.disable_ack_check = true,
    };
    if (i2c_master_bus_add_device(bus, &dev, &s_dev) != ESP_OK) {
        ESP_LOGW(TAG, "%s: could not add 0x%02x", name, ATECC_ADDR);
        s_dev = NULL;
        return false;
    }
    s_bus = bus;
    s_bus_name = name;
    i2c_bus_atecc_sleep(bus, s_dev);
    vTaskDelay(pdMS_TO_TICKS(20));
    return true;
}

static esp_err_t atecc_init_locked(void);

esp_err_t atecc_init(void) {
    s_ok = false;
    (void)i2c_bus_atecc_lock(5000);
    esp_err_t e = atecc_init_locked();
    i2c_bus_atecc_unlock();
    return e;
}

static esp_err_t atecc_init_locked(void) {
    /* The ATECC608B was moved to I2C1; the battery driver normally created it already. */
    i2c_master_bus_handle_t b1 = i2c_bus1_get();
    i2c_master_bus_handle_t b0 = i2c_bus0_get();
    if (!try_bus(b1, "I2C1 SDA8/SCL9") && !try_bus(b0, "I2C0 SDA21/SCL47")) {
        ESP_LOGW(TAG, "ATECC608B NOT found at 0x%02x on I2C1 SDA%d/SCL%d nor I2C0 SDA%d/SCL%d "
                      "(no wake response; check VIN 3.3V, GND, SDA/SCL not swapped)",
                 ATECC_ADDR, I2C1_SDA_GPIO, I2C1_SCL_GPIO, I2C0_SDA_GPIO, I2C0_SCL_GPIO);
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGI(TAG, "ATECC608B detected on %s", s_bus_name);

    static ATCAIfaceCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.iface_type = ATCA_CUSTOM_IFACE;
    cfg.devtype = ATECC608;
    cfg.wake_delay = 1500;
    cfg.rx_retries = 20;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halinit) = hal_init;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halpostinit) = hal_post_init;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halsend) = hal_send;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halreceive) = hal_receive;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halwake) = hal_wake;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halidle) = hal_idle;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halsleep) = hal_sleep;
    ATCA_IFACECFG_VALUE(&cfg, atcacustom.halrelease) = hal_release;

    ATCA_STATUS st = atcab_init(&cfg);
    if (st != ATCA_SUCCESS) {
        ESP_LOGW(TAG, "ATECC608B detection FAILED: atcab_init status=0x%02x", (unsigned)st);
        goto fail;
    }

    uint8_t rev[4] = {0};
    uint8_t sn[ATCA_SERIAL_NUM_SIZE] = {0};
    uint8_t rnd[RANDOM_NUM_SIZE] = {0};
    bool cfg_locked = false, data_locked = false;

    if ((st = atcab_info(rev)) != ATCA_SUCCESS) {
        ESP_LOGW(TAG, "ATECC608B detection FAILED: info status=0x%02x", (unsigned)st);
        goto fail;
    }
    if ((st = atcab_read_serial_number(sn)) != ATCA_SUCCESS) {
        ESP_LOGW(TAG, "ATECC608B detection FAILED: read serial status=0x%02x", (unsigned)st);
        goto fail;
    }
    if ((st = atcab_is_locked(LOCK_ZONE_CONFIG, &cfg_locked)) != ATCA_SUCCESS ||
        (st = atcab_is_locked(LOCK_ZONE_DATA, &data_locked)) != ATCA_SUCCESS) {
        ESP_LOGW(TAG, "ATECC608B detection FAILED: lock status read=0x%02x", (unsigned)st);
        goto fail;
    }
    ATCA_STATUS rst = random_no_seed_update(rnd);

    char sn_hex[ATCA_SERIAL_NUM_SIZE * 2 + 1];
    for (int i = 0; i < ATCA_SERIAL_NUM_SIZE; i++) snprintf(&sn_hex[i * 2], 3, "%02X", sn[i]);

    ESP_LOGI(TAG, "ATECC608B found on %s, SN=%s, rev=%02X%02X%02X%02X, config locked: %s, data locked: %s",
             s_bus_name, sn_hex, rev[0], rev[1], rev[2], rev[3],
             cfg_locked ? "yes" : "no", data_locked ? "yes" : "no");
    if (rst == ATCA_SUCCESS) {
        ESP_LOGI(TAG, "random liveness OK (%02x%02x...)%s", rnd[0], rnd[1],
                 cfg_locked ? "" : " — fixed test pattern until the config zone is locked");
    } else {
        ESP_LOGW(TAG, "random liveness FAILED status=0x%02x", (unsigned)rst);
    }
    memset(rnd, 0, sizeof(rnd));
    if (hal_wake(NULL) == ATCA_SUCCESS) (void)hal_sleep(NULL);
    s_ok = true;
    return ESP_OK;

fail:
    (void)atcab_release();
    if (s_dev) {
        (void)i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }
    s_ok = false;
    return ESP_FAIL;
}
