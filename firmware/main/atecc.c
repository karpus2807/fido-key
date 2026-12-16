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
 * atecc_init() is STRICTLY READ-ONLY: only Info, Read (serial / lock bytes) and Random
 * with no seed update. The write / genkey / lock wrappers at the end of this file are
 * only called from the explicit, admin + PIN gated provisioning flow (fk_provision.c).
 */

static const char *TAG = "atecc";
#define ATECC_ADDR 0x60

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static bool s_ok;
static const char *s_bus_name = "none";
static bool s_cfg_locked;
static bool s_data_locked;
static uint8_t s_sn[ATCA_SERIAL_NUM_SIZE];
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

    memcpy(s_sn, sn, sizeof(s_sn));
    s_cfg_locked = cfg_locked;
    s_data_locked = data_locked;
    /* Serial is masked in the log (first and last byte only). */
    ESP_LOGI(TAG, "ATECC608B found on %s, SN=%02X..%02X, rev=%02X%02X%02X%02X, config locked: %s, data locked: %s",
             s_bus_name, sn[0], sn[ATCA_SERIAL_NUM_SIZE - 1], rev[0], rev[1], rev[2], rev[3],
             cfg_locked ? "yes" : "no", data_locked ? "yes" : "no");
    if (rst == ATCA_SUCCESS) {
        bool pattern = true;
        for (int i = 0; i < RANDOM_NUM_SIZE; i++) if (rnd[i] != 0xFF) pattern = false;
        ESP_LOGI(TAG, "random liveness OK (%s)%s", pattern ? "test pattern" : "random",
                 cfg_locked ? "" : " - fixed test pattern until the config zone is locked");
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

/* ------------------------------------------------------------------------------------
 * Lock-holding wrappers. Each takes the ATECC mutex (bus users cannot interleave), runs
 * one cryptoauthlib call, then puts the chip to sleep (TempKey is not needed across calls).
 * ---------------------------------------------------------------------------------- */
#define CHIP_LOCK_MS 3000

static bool chip_begin(void) {
    if (!s_ok) return false;
    return i2c_bus_atecc_lock(CHIP_LOCK_MS);
}

static esp_err_t chip_end(ATCA_STATUS st, const char *what) {
    if (hal_wake(NULL) == ATCA_SUCCESS) (void)hal_sleep(NULL);
    i2c_bus_atecc_unlock();
    if (st != ATCA_SUCCESS) {
        ESP_LOGW(TAG, "%s failed: status=0x%02x", what, (unsigned)st);
        return ESP_FAIL;
    }
    return ESP_OK;
}

bool atecc_config_locked(void) { return s_ok && s_cfg_locked; }
bool atecc_data_locked(void) { return s_ok && s_data_locked; }

bool atecc_serial(uint8_t out[9]) {
    if (!s_ok || !out) return false;
    memcpy(out, s_sn, ATCA_SERIAL_NUM_SIZE);
    return true;
}

esp_err_t atecc_refresh_lock_state(void) {
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    bool c = false, d = false;
    ATCA_STATUS st = atcab_is_locked(LOCK_ZONE_CONFIG, &c);
    if (st == ATCA_SUCCESS) st = atcab_is_locked(LOCK_ZONE_DATA, &d);
    if (st == ATCA_SUCCESS) {
        s_cfg_locked = c;
        s_data_locked = d;
    }
    return chip_end(st, "lock state read");
}

esp_err_t atecc_read_config(uint8_t out[128]) {
    if (!out) return ESP_ERR_INVALID_ARG;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_read_config_zone(out), "config read");
}

esp_err_t atecc_mac(uint16_t slot, const uint8_t challenge[32], uint8_t out[32]) {
    if (!challenge || !out || slot > 15) return ESP_ERR_INVALID_ARG;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_mac(MAC_MODE_CHALLENGE, slot, challenge, out), "mac");
}

esp_err_t atecc_random(uint8_t out[32]) {
    if (!out) return ESP_ERR_INVALID_ARG;
    if (!s_cfg_locked) return ESP_ERR_INVALID_STATE;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    ATCA_STATUS st = atcab_random(out);
    esp_err_t e = chip_end(st, "random");
    if (e == ESP_OK) {
        bool pattern = true;
        for (int i = 0; i < 32; i++) if (out[i] != 0xFF) pattern = false;
        if (pattern) {
            memset(out, 0, 32);
            ESP_LOGW(TAG, "random returned the test pattern");
            return ESP_ERR_INVALID_RESPONSE;
        }
    }
    return e;
}

esp_err_t atecc_get_pubkey(uint16_t slot, uint8_t pub[64]) {
    if (!pub || slot > 15) return ESP_ERR_INVALID_ARG;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_get_pubkey(slot, pub), "get pubkey");
}

esp_err_t atecc_sign(uint16_t slot, const uint8_t digest[32], uint8_t sig[64]) {
    if (!digest || !sig || slot > 15) return ESP_ERR_INVALID_ARG;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_sign(slot, digest, sig), "sign");
}

esp_err_t atecc_counter_read(uint16_t id, uint32_t *value) {
    if (!value || id > 1) return ESP_ERR_INVALID_ARG;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_counter_read(id, value), "counter read");
}

esp_err_t atecc_counter_increment(uint16_t id, uint32_t *value) {
    if (!value || id > 1) return ESP_ERR_INVALID_ARG;
    if (!s_cfg_locked) return ESP_ERR_INVALID_STATE;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_counter_increment(id, value), "counter increment");
}

/* Locks the config zone only if the chip's config CRC equals the CRC of expected_config,
 * so a config that changed between our compare and the lock is never frozen. */
esp_err_t atecc_lock_config_crc(const uint8_t expected_config[128]) {
    if (!expected_config) return ESP_ERR_INVALID_ARG;
    uint8_t crc[2] = {0};
    atCRC(ATCA_ECC_CONFIG_SIZE, expected_config, crc);
    uint16_t summary = (uint16_t)crc[0] | ((uint16_t)crc[1] << 8);
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    ATCA_STATUS st = atcab_lock_config_zone_crc(summary);
    esp_err_t e = chip_end(st, "LOCK CONFIG");
    if (e == ESP_OK) s_cfg_locked = true;
    return e;
}

esp_err_t atecc_write_slot32(uint16_t slot, const uint8_t data[32]) {
    if (!data || slot > 15) return ESP_ERR_INVALID_ARG;
    if (s_data_locked) return ESP_ERR_INVALID_STATE; /* clear writes only before the data lock */
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_write_zone(ATCA_ZONE_DATA, slot, 0, 0, data, 32), "slot write");
}

esp_err_t atecc_genkey(uint16_t slot, uint8_t pub[64]) {
    if (!pub || slot > 15) return ESP_ERR_INVALID_ARG;
    if (!s_cfg_locked) return ESP_ERR_INVALID_STATE;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    return chip_end(atcab_genkey(slot, pub), "genkey");
}

esp_err_t atecc_lock_data(void) {
    if (!s_cfg_locked) return ESP_ERR_INVALID_STATE;
    if (!chip_begin()) return ESP_ERR_INVALID_STATE;
    ATCA_STATUS st = atcab_lock_data_zone();
    esp_err_t e = chip_end(st, "LOCK DATA");
    if (e == ESP_OK) s_data_locked = true;
    return e;
}
