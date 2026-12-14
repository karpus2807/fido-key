#include "i2c_bus.h"

#include <string.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "i2c";

/*
 * Why the FIRST i2cscan after boot used to glitch (fake ACK at a random address, then
 * "probe device timeout"): the console starts at the same moment Wi-Fi/NVS/TinyUSB come
 * up. The I2C ISR is not IRAM-safe (CONFIG_I2C_ISR_IRAM_SAFE is off), so while the flash
 * cache is off (NVS/Wi-Fi init writes) and while prio-23 Wi-Fi tasks run, the I2C
 * interrupt of a probe is serviced late. The old code waited only 20 ms (2 ticks at
 * 100 Hz), gave up, and the LATE event of probe N was then taken as the answer of probe
 * N+1 (= fake ACK) while the hardware was still busy for the next one (= timeout).
 * Fix: probes wait up to PROBE_TIMEOUT_MS, a timed-out probe is retried after a bus
 * reset, an ACK at an unexpected address must be confirmed by a second probe, and all
 * users of a bus serialise on one recursive mutex.
 */
#define PROBE_TIMEOUT_MS 150
#define LOCK_SLOTS       2

typedef struct {
    i2c_master_bus_handle_t bus;
    SemaphoreHandle_t mtx;
} bus_lock_t;

static bus_lock_t s_locks[LOCK_SLOTS];
static portMUX_TYPE s_slot_mux = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_atecc_mtx;
static i2c_master_bus_handle_t s_bus0, s_bus1;
/* Per bus: probes that timed out once and then succeeded after a bus reset (scan diagnostics).
 * Each counter is only touched with that bus's lock held. Index 2 = other/unknown bus. */
static int s_recovered[3];
static int bus_index(i2c_master_bus_handle_t bus);

static SemaphoreHandle_t slot_find(i2c_master_bus_handle_t bus) {
    SemaphoreHandle_t out = NULL;
    taskENTER_CRITICAL(&s_slot_mux);
    for (int i = 0; i < LOCK_SLOTS; i++) {
        if (s_locks[i].bus == bus) { out = s_locks[i].mtx; break; }
    }
    taskEXIT_CRITICAL(&s_slot_mux);
    return out;
}

static SemaphoreHandle_t slot_mutex(i2c_master_bus_handle_t bus) {
    if (!bus) return NULL;
    SemaphoreHandle_t out = slot_find(bus);
    if (out) return out;
    SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
    if (!fresh) return NULL;
    taskENTER_CRITICAL(&s_slot_mux);
    for (int i = 0; i < LOCK_SLOTS; i++) {
        if (s_locks[i].bus == bus) { out = s_locks[i].mtx; break; }
    }
    if (!out) {
        for (int i = 0; i < LOCK_SLOTS; i++) {
            if (!s_locks[i].bus) {
                s_locks[i].bus = bus;
                s_locks[i].mtx = fresh;
                out = fresh;
                fresh = NULL;
                break;
            }
        }
    }
    taskEXIT_CRITICAL(&s_slot_mux);
    if (fresh) vSemaphoreDelete(fresh);
    return out;
}

bool i2c_bus_lock(i2c_master_bus_handle_t bus, uint32_t timeout_ms) {
    SemaphoreHandle_t m = slot_mutex(bus);
    if (!m) return false;
    return xSemaphoreTakeRecursive(m, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

void i2c_bus_unlock(i2c_master_bus_handle_t bus) {
    SemaphoreHandle_t m = slot_mutex(bus);
    if (m) xSemaphoreGiveRecursive(m);
}

bool i2c_bus_atecc_lock(uint32_t timeout_ms) {
    if (!s_atecc_mtx) {
        SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
        taskENTER_CRITICAL(&s_slot_mux);
        if (!s_atecc_mtx) { s_atecc_mtx = fresh; fresh = NULL; }
        taskEXIT_CRITICAL(&s_slot_mux);
        if (fresh) vSemaphoreDelete(fresh);
    }
    return xSemaphoreTakeRecursive(s_atecc_mtx, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

void i2c_bus_atecc_unlock(void) {
    if (s_atecc_mtx) xSemaphoreGiveRecursive(s_atecc_mtx);
}

static i2c_master_bus_handle_t bus_create(i2c_port_num_t port, int sda, int scl) {
    gpio_reset_pin((gpio_num_t)sda);
    gpio_reset_pin((gpio_num_t)scl);
    i2c_master_bus_config_t cfg = {
        .i2c_port = port,
        .sda_io_num = sda,
        .scl_io_num = scl,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    i2c_master_bus_handle_t b = NULL;
    if (i2c_new_master_bus(&cfg, &b) != ESP_OK) {
        ESP_LOGW(TAG, "I2C%d bus SDA%d/SCL%d failed", (int)port, sda, scl);
        return NULL;
    }
    (void)slot_mutex(b); /* register the bus lock before any task can race to create it */
    return b;
}

/* Serialises lazy bus creation so two tasks cannot both create the same bus. */
static SemaphoreHandle_t s_create_mtx;
static void create_lock(void) {
    if (!s_create_mtx) {
        SemaphoreHandle_t fresh = xSemaphoreCreateMutex();
        taskENTER_CRITICAL(&s_slot_mux);
        if (!s_create_mtx) { s_create_mtx = fresh; fresh = NULL; }
        taskEXIT_CRITICAL(&s_slot_mux);
        if (fresh) vSemaphoreDelete(fresh);
    }
    if (s_create_mtx) xSemaphoreTake(s_create_mtx, portMAX_DELAY);
}
static void create_unlock(void) {
    if (s_create_mtx) xSemaphoreGive(s_create_mtx);
}

i2c_master_bus_handle_t i2c_bus0_get(void) {
    create_lock();
    if (!s_bus0) s_bus0 = bus_create(I2C_NUM_0, I2C0_SDA_GPIO, I2C0_SCL_GPIO);
    i2c_master_bus_handle_t b = s_bus0;
    create_unlock();
    return b;
}

i2c_master_bus_handle_t i2c_bus1_get(void) {
    create_lock();
    if (!s_bus1) s_bus1 = bus_create(I2C_NUM_1, I2C1_SDA_GPIO, I2C1_SCL_GPIO);
    i2c_master_bus_handle_t b = s_bus1;
    create_unlock();
    return b;
}

static const char *known_name(uint8_t addr) {
    switch (addr) {
    case 0x60: return "ATECC608B";
    case 0x68: return "DS3231 RTC";
    case 0x57: return "AT24C32 EEPROM (DS3231 module)";
    case 0x36: return "MAX17043 fuel gauge";
    case 0x32: return "MAX1704x clone";
    default:   return "unknown";
    }
}

static bool known_addr(uint8_t addr) {
    return addr == 0x60 || addr == 0x68 || addr == 0x57 || addr == 0x36 || addr == 0x32;
}

static int bus_index(i2c_master_bus_handle_t bus) {
    if (bus && bus == s_bus0) return 0;
    if (bus && bus == s_bus1) return 1;
    return 2;
}

/* Caller holds the bus lock. */
static esp_err_t probe_locked(i2c_master_bus_handle_t bus, uint8_t addr, int64_t *dur_us) {
    int64_t t0 = esp_timer_get_time();
    esp_err_t e = i2c_master_probe(bus, addr, PROBE_TIMEOUT_MS);
    if (e == ESP_ERR_TIMEOUT) {
        /* Let a late ISR event drain, free the bus, then retry once. */
        vTaskDelay(pdMS_TO_TICKS(30));
        (void)i2c_master_bus_reset(bus);
        e = i2c_master_probe(bus, addr, PROBE_TIMEOUT_MS);
        if (e != ESP_ERR_TIMEOUT) s_recovered[bus_index(bus)]++;
    }
    if (dur_us) *dur_us = esp_timer_get_time() - t0;
    return e;
}

esp_err_t i2c_bus_probe(i2c_master_bus_handle_t bus, uint8_t addr) {
    if (!bus) return ESP_ERR_INVALID_ARG;
    if (!i2c_bus_lock(bus, 500)) return ESP_ERR_TIMEOUT;
    esp_err_t e = probe_locked(bus, addr, NULL);
    i2c_bus_unlock(bus);
    return e;
}

esp_err_t i2c_bus_atecc_wake(i2c_master_bus_handle_t bus, i2c_master_dev_handle_t dev,
                             uint8_t resp[4], esp_err_t *rx_err) {
    uint8_t tmp[4] = {0};
    if (!resp) resp = tmp;
    memset(resp, 0, 4);
    if (rx_err) *rx_err = ESP_OK;
    if (!bus) return ESP_ERR_INVALID_ARG;
    if (!i2c_bus_lock(bus, 500)) return ESP_ERR_TIMEOUT;

    i2c_master_dev_handle_t d = dev;
    if (!d) {
        i2c_device_config_t cfg = {
            .dev_addr_length = I2C_ADDR_BIT_LEN_7,
            .device_address = 0x60,
            .scl_speed_hz = 100000,
        };
        if (i2c_master_bus_add_device(bus, &cfg, &d) != ESP_OK) d = NULL;
    }
    esp_err_t ret = ESP_ERR_NOT_FOUND;
    if (d) {
        /* SDA low for the 8 zero address bits at 100 kHz (~80 us >= tWLO 60 us). The
         * general-call is NACKed by everyone else and writes nothing. */
        (void)i2c_master_probe(bus, 0x00, PROBE_TIMEOUT_MS);
        esp_rom_delay_us(1500); /* tWHI */
        esp_err_t e = i2c_master_receive(d, resp, 4, 50);
        if (rx_err) *rx_err = e;
        if (e == ESP_OK) {
            ret = (resp[0] == 0x04 && resp[1] == 0x11 && resp[2] == 0x33 && resp[3] == 0x43)
                      ? ESP_OK : ESP_ERR_INVALID_RESPONSE;
        }
        if (!dev) (void)i2c_master_bus_rm_device(d);
    }
    i2c_bus_unlock(bus);
    return ret;
}

void i2c_bus_atecc_sleep(i2c_master_bus_handle_t bus, i2c_master_dev_handle_t dev) {
    if (!bus) return;
    if (!i2c_bus_lock(bus, 500)) return;
    i2c_master_dev_handle_t d = dev;
    if (!d) {
        i2c_device_config_t cfg = {
            .dev_addr_length = I2C_ADDR_BIT_LEN_7,
            .device_address = 0x60,
            .scl_speed_hz = 100000,
            .flags.disable_ack_check = true,
        };
        if (i2c_master_bus_add_device(bus, &cfg, &d) != ESP_OK) d = NULL;
    }
    if (d) {
        const uint8_t sleep_word = 0x01;
        (void)i2c_master_transmit(d, &sleep_word, 1, 50);
        if (!dev) (void)i2c_master_bus_rm_device(d);
    }
    i2c_bus_unlock(bus);
}

int i2c_bus_scan(i2c_master_bus_handle_t bus, const char *name) {
    if (!bus) {
        ESP_LOGW(TAG, "%s: no bus, scan skipped", name);
        return 0;
    }
    /* Lock order is always ATECC lock first, then bus lock (same as atecc_init),
     * so the two locks cannot deadlock. Only release locks actually taken. */
    bool atecc_locked = i2c_bus_atecc_lock(2000);
    if (!atecc_locked) {
        ESP_LOGW(TAG, "%s: ATECC lock busy, scan skipped", name);
        return 0;
    }
    if (!i2c_bus_lock(bus, 2000)) {
        ESP_LOGW(TAG, "%s: bus busy, scan skipped", name);
        i2c_bus_atecc_unlock();
        return 0;
    }

    /* 1) ATECC wake: a sleeping ATECC608B NACKs its own address, so wake it first. */
    uint8_t wr[4] = {0};
    esp_err_t rx = ESP_OK;
    esp_err_t wk = i2c_bus_atecc_wake(bus, NULL, wr, &rx);

    /* 2) Probe every address (awake ATECC now ACKs 0x60). */
    bool seen[0x80] = {0};
    int found = 0, spurious = 0, retried_slow = 0;
    uint8_t spurious_addr[4] = {0};
    s_recovered[bus_index(bus)] = 0;
    int64_t worst_us = 0;
    uint8_t worst_addr = 0;
    bool stuck = false;
    uint8_t stuck_addr = 0;
    for (uint8_t a = 0x08; a <= 0x77; a++) {
        if ((a & 0x0F) == 0) {
            /* Long scan with the ATECC/bus locks held: yield and feed the TWDT if subscribed. */
            if (esp_task_wdt_status(NULL) == ESP_OK) (void)esp_task_wdt_reset();
            vTaskDelay(1);
        }
        int64_t us = 0;
        esp_err_t e = probe_locked(bus, a, &us);
        if (us > worst_us) { worst_us = us; worst_addr = a; }
        if (us > 10000) retried_slow++;
        if (e == ESP_ERR_NOT_FOUND && known_addr(a)) {
            /* A real, known device must not be missed because of one noisy transaction. */
            vTaskDelay(1);
            e = probe_locked(bus, a, NULL);
        }
        if (e == ESP_OK) {
            /* A real device ACKs every time; a noise glitch (Wi-Fi start-up) does not. */
            /* Noise bursts last a few ms and can hit neighbouring probes: re-check after a tick. */
            vTaskDelay(1);
            esp_err_t e2 = probe_locked(bus, a, NULL);
            if (e2 != ESP_OK) { if (spurious < 4) spurious_addr[spurious] = a; spurious++; continue; }
        }
        if (e == ESP_OK) {
            seen[a] = true;
            found++;
        } else if (e == ESP_ERR_TIMEOUT) {
            stuck = true;
            stuck_addr = a;
            break;
        }
    }

    /* 3) Sleep the ATECC again if it answered the wake. */
    if (wk == ESP_OK) i2c_bus_atecc_sleep(bus, NULL);

    i2c_bus_unlock(bus);
    i2c_bus_atecc_unlock();

    for (int a = 0x08; a <= 0x77; a++)
        if (seen[a]) ESP_LOGI(TAG, "%s: 0x%02x ACK (%s)", name, a, known_name((uint8_t)a));
    if (stuck)
        ESP_LOGW(TAG, "%s: bus still stuck after reset+retry at 0x%02x (SDA/SCL held low? missing pull-ups?)",
                 name, stuck_addr);
    if (spurious)
        ESP_LOGW(TAG, "%s: %d unconfirmed ACK(s) discarded, first at 0x%02x (bus noise)", name, spurious,
                 spurious_addr[0]);
    const int recovered = s_recovered[bus_index(bus)];
    if (recovered)
        ESP_LOGW(TAG, "%s: %d probe timeout(s) recovered by bus reset + retry", name, recovered);
    ESP_LOGI(TAG, "%s: slowest probe %lld us at 0x%02x, %d probe(s) >10 ms", name,
             (long long)worst_us, worst_addr, retried_slow);

    if (wk == ESP_OK) {
        ESP_LOGI(TAG, "%s: ATECC608B wake OK, status packet %02X %02X %02X %02X", name,
                 wr[0], wr[1], wr[2], wr[3]);
    } else if (wk == ESP_ERR_INVALID_RESPONSE) {
        ESP_LOGW(TAG, "%s: 0x60 answered the wake with %02X %02X %02X %02X (not 04 11 33 43)", name,
                 wr[0], wr[1], wr[2], wr[3]);
    } else {
        ESP_LOGI(TAG, "%s: ATECC608B wake: no response (read 0x60 -> %s)", name, esp_err_to_name(rx));
    }
    ESP_LOGI(TAG, "%s: 0x60 ATECC608B %s, 0x68 DS3231 %s, 0x57 EEPROM %s, 0x36 MAX17043 %s", name,
             (wk == ESP_OK) ? "FOUND (wake ok)" : (seen[0x60] ? "ACK but no valid wake packet" : "missing"),
             seen[0x68] ? "FOUND" : "missing", seen[0x57] ? "FOUND" : "missing",
             seen[0x36] ? "FOUND" : "missing");
    ESP_LOGI(TAG, "%s: scan done, %d device(s)", name, found);
    return found;
}

int i2c_bus_scan_pins(i2c_port_num_t port, int sda, int scl, const char *name) {
    i2c_master_bus_handle_t bus = NULL;
    if (port == I2C_NUM_0 && sda == I2C0_SDA_GPIO && scl == I2C0_SCL_GPIO) bus = i2c_bus0_get();
    else if (port == I2C_NUM_1 && sda == I2C1_SDA_GPIO && scl == I2C1_SCL_GPIO) bus = i2c_bus1_get();
    if (!bus) {
        ESP_LOGW(TAG, "%s: no shared bus for these pins", name);
        return 0;
    }
    return i2c_bus_scan(bus, name);
}
