#include "battery.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "i2c_bus.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "bat";

#define BAT_ADC_GPIO   GPIO_NUM_4
#define BAT_CHRG_GPIO  GPIO_NUM_5
#define BAT_STDBY_GPIO GPIO_NUM_6

/* Dedicated I2C1 (GPIO8/9) — not the DS3231 bus on 21/47. The bus itself is owned by
 * i2c_bus.c (shared with the ATECC608B at 0x60: no address clash with 0x36/0x32). */
#define MAX_OWN_SDA    I2C1_SDA_GPIO
#define MAX_OWN_SCL    I2C1_SCL_GPIO

#define MAX17_ADDR_A   0x36
#define MAX17_ADDR_B   0x32
#define MAX17_VCELL    0x02
#define MAX17_SOC      0x04
#define MAX17_MODE     0x06
#define MAX17_VER      0x08
#define MAX17_CONFIG   0x0C
#define MAX17_COMMAND  0xFE

/* AliExpress 0x32 clones latch VCELL only ~300 ms after Quick-Start. */
#define MAX_QS_WAIT_MS 300

#define DIVIDER_NUM 2
#define SAMPLE_N    8

static adc_oneshot_unit_handle_t s_adc;
static adc_cali_handle_t s_cali;
static bool s_cali_ok;
static bool s_adc_ok;
static bool s_ready;
static bool s_use_max;
static bool s_is_17043;
static i2c_master_bus_handle_t s_max_bus;
static i2c_master_dev_handle_t s_max_dev;
static bat_status_t s_st;

static int mv_to_percent(int mv) {
    static const struct { int mv; int pct; } lut[] = {
        {3300, 0},  {3400, 5},  {3500, 10}, {3550, 15}, {3600, 20},
        {3650, 30}, {3700, 40}, {3750, 50}, {3800, 60}, {3850, 70},
        {3900, 78}, {3950, 85}, {4000, 90}, {4050, 95}, {4100, 98},
        {4180, 100},
    };
    if (mv <= lut[0].mv) return 0;
    const int n = (int)(sizeof(lut) / sizeof(lut[0]));
    if (mv >= lut[n - 1].mv) return 100;
    for (int i = 1; i < n; i++) {
        if (mv <= lut[i].mv) {
            int dm = lut[i].mv - lut[i - 1].mv;
            int dp = lut[i].pct - lut[i - 1].pct;
            int t = mv - lut[i - 1].mv;
            return lut[i - 1].pct + (dm ? (t * dp) / dm : 0);
        }
    }
    return 100;
}

static bool adc_calibration_init(adc_unit_t unit, adc_channel_t chan, adc_atten_t atten,
                                 adc_cali_handle_t *out) {
    adc_cali_handle_t handle = NULL;
    bool ok = false;
#if ADC_CALI_SCHEME_CURVE_FITTING_SUPPORTED
    adc_cali_curve_fitting_config_t cfg = {
        .unit_id = unit,
        .chan = chan,
        .atten = atten,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    if (adc_cali_create_scheme_curve_fitting(&cfg, &handle) == ESP_OK) ok = true;
#endif
#if ADC_CALI_SCHEME_LINE_FITTING_SUPPORTED
    if (!ok) {
        adc_cali_line_fitting_config_t cfg = {
            .unit_id = unit,
            .atten = atten,
            .bitwidth = ADC_BITWIDTH_DEFAULT,
        };
        if (adc_cali_create_scheme_line_fitting(&cfg, &handle) == ESP_OK) ok = true;
    }
#endif
    *out = handle;
    (void)chan;
    return ok;
}

static int vcell_to_mv(uint16_t vcell) {
    if (s_is_17043)
        return (int)(((uint32_t)(vcell >> 4) * 1250u) / 1000u);
    return (int)(((uint32_t)vcell * 78125u) / 1000000u);
}

static esp_err_t max_read_u16(uint8_t reg, uint16_t *val) {
    uint8_t buf[2] = {0};
    if (!s_max_bus || !s_max_dev) return ESP_ERR_INVALID_STATE;
    if (!i2c_bus_lock(s_max_bus, 300)) return ESP_ERR_TIMEOUT;
    esp_err_t e = i2c_master_transmit_receive(s_max_dev, &reg, 1, buf, 2, 100);
    i2c_bus_unlock(s_max_bus);
    if (e != ESP_OK) return e;
    *val = ((uint16_t)buf[0] << 8) | buf[1];
    return ESP_OK;
}

static esp_err_t max_write_u16(uint8_t reg, uint16_t val) {
    uint8_t buf[3] = {reg, (uint8_t)(val >> 8), (uint8_t)(val & 0xFF)};
    if (!s_max_bus || !s_max_dev) return ESP_ERR_INVALID_STATE;
    if (!i2c_bus_lock(s_max_bus, 300)) return ESP_ERR_TIMEOUT;
    esp_err_t e = i2c_master_transmit(s_max_dev, buf, 3, 100);
    i2c_bus_unlock(s_max_bus);
    return e;
}

/* Quick-start is issued once in battery_init(); the poll path only reads VCELL
 * so the FIDO loop never pays the 300 ms quick-start delay. */
static esp_err_t max_read_vcell(uint16_t *vcell) {
    return max_read_u16(MAX17_VCELL, vcell);
}

static bool max17_bind_addr(i2c_master_bus_handle_t bus, uint8_t addr) {
    i2c_device_config_t dev = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = addr,
        .scl_speed_hz = 100000,
    };
    if (i2c_master_bus_add_device(bus, &dev, &s_max_dev) != ESP_OK) {
        s_max_dev = NULL;
        return false;
    }

    uint16_t ver = 0;
    if (max_read_u16(MAX17_VER, &ver) != ESP_OK || ver == 0 || ver == 0xFFFF) {
        i2c_master_bus_rm_device(s_max_dev);
        s_max_dev = NULL;
        return false;
    }

    s_is_17043 = true;

    uint16_t cfg = 0;
    if (max_read_u16(MAX17_CONFIG, &cfg) == ESP_OK) {
        uint16_t awake = (cfg & (uint16_t)~0x0080);
        if (awake != cfg) (void)max_write_u16(MAX17_CONFIG, awake);
    }

    (void)max_write_u16(MAX17_COMMAND, 0x5400);
    vTaskDelay(pdMS_TO_TICKS(200));

    /* One quick-start at init (with its settle delay) instead of on every poll. */
    (void)max_write_u16(MAX17_MODE, 0x4000);
    vTaskDelay(pdMS_TO_TICKS(MAX_QS_WAIT_MS));

    uint16_t raw_v = 0, raw_soc = 0;
    (void)max_read_vcell(&raw_v);
    (void)max_read_u16(MAX17_SOC, &raw_soc);

    ESP_LOGI(TAG, "MAX1704x OK ver=0x%04x addr=0x%02x SDA%d/SCL%d SOC=%d%% VCELL=%dmV",
             ver, addr, MAX_OWN_SDA, MAX_OWN_SCL, (int)(raw_soc >> 8), vcell_to_mv(raw_v));
    return true;
}

i2c_master_bus_handle_t battery_i2c_bus(void) { return i2c_bus1_get(); }

static bool max17_probe(void) {
    /* The bus stays alive afterwards even without a fuel gauge: the ATECC608B and the
     * i2cscan command use it too. */
    s_max_bus = i2c_bus1_get();
    if (!s_max_bus) return false;
    (void)i2c_bus_scan(s_max_bus, "I2C1 SDA8/SCL9");

    if (max17_bind_addr(s_max_bus, MAX17_ADDR_A)) return true;
    if (max17_bind_addr(s_max_bus, MAX17_ADDR_B)) return true;

    s_max_dev = NULL; /* MAX17043 absent: bus kept, ADC fallback */
    return false;
}

static void adc_setup(void) {
    adc_oneshot_unit_init_cfg_t ucfg = { .unit_id = ADC_UNIT_1 };
    if (adc_oneshot_new_unit(&ucfg, &s_adc) != ESP_OK) return;

    adc_channel_t chan = 0;
    adc_unit_t unit = ADC_UNIT_1;
    if (adc_oneshot_io_to_channel(BAT_ADC_GPIO, &unit, &chan) != ESP_OK) return;

    adc_oneshot_chan_cfg_t ccfg = {
        .atten = ADC_ATTEN_DB_12,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    if (adc_oneshot_config_channel(s_adc, chan, &ccfg) != ESP_OK) return;
    s_cali_ok = adc_calibration_init(ADC_UNIT_1, chan, ADC_ATTEN_DB_12, &s_cali);
    s_adc_ok = true;
    ESP_LOGI(TAG, "ADC fallback GPIO%d ready", (int)BAT_ADC_GPIO);
}

esp_err_t battery_init(void) {
    memset(&s_st, 0, sizeof(s_st));

    gpio_config_t io = {
        .pin_bit_mask = (1ULL << BAT_CHRG_GPIO) | (1ULL << BAT_STDBY_GPIO),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&io));

    s_use_max = max17_probe();
    if (!s_use_max) {
        ESP_LOGW(TAG, "MAX1704x not on GPIO%d/%d — ADC fallback", MAX_OWN_SDA, MAX_OWN_SCL);
        adc_setup();
    }

    s_ready = true;
    s_st.ready = true;
    s_st.max17048 = s_use_max;
    s_st.percent = -1;
    battery_poll();
    if (s_use_max)
        ESP_LOGI(TAG, "battery %d%% @ %dmV", s_st.percent, s_st.mv);
    return ESP_OK;
}

static void poll_charge_pins(void) {
    bool chrg = (gpio_get_level(BAT_CHRG_GPIO) == 0);
    bool stdby = (gpio_get_level(BAT_STDBY_GPIO) == 0);
    s_st.usb_power = chrg || stdby;
    if (chrg) s_st.state = BAT_CHARGING;
    else if (stdby) s_st.state = BAT_FULL;
    else s_st.state = BAT_DISCHARGING;
}

static void poll_max17(void) {
    uint16_t soc_reg = 0, vcell = 0;
    if (max_read_u16(MAX17_SOC, &soc_reg) != ESP_OK) {
        s_use_max = false;
        s_st.max17048 = false;
        ESP_LOGW(TAG, "MAX1704x read failed — falling back");
        if (!s_adc_ok) adc_setup();
        return;
    }
    if (max_read_vcell(&vcell) != ESP_OK) vcell = 0;

    s_st.mv = vcell_to_mv(vcell);
    s_st.max17048 = true;

    if (s_st.mv < 2000) {
        s_st.percent = -1;
        return;
    }

    /* Clone SOC is often nonsense (>100%); prefer voltage LUT. */
    int soc_pct = (int)(soc_reg >> 8);
    int v_for_lut = s_st.mv > 4200 ? 4200 : s_st.mv;
    int v_pct = mv_to_percent(v_for_lut);
    int pct = v_pct;
    if (soc_pct >= 0 && soc_pct <= 100) {
        int diff = soc_pct - v_pct;
        if (diff < 0) diff = -diff;
        if (diff <= 25) pct = (soc_pct + v_pct) / 2;
    }

    if (s_st.percent < 0) s_st.percent = pct;
    else s_st.percent = (s_st.percent * 2 + pct) / 3;
}

static void poll_adc(void) {
    if (!s_adc_ok) {
        s_st.percent = -1;
        return;
    }
    adc_channel_t chan = 0;
    adc_unit_t unit = ADC_UNIT_1;
    if (adc_oneshot_io_to_channel(BAT_ADC_GPIO, &unit, &chan) != ESP_OK) return;

    int sum = 0, n_ok = 0;
    for (int i = 0; i < SAMPLE_N; i++) {
        int raw = 0;
        if (adc_oneshot_read(s_adc, chan, &raw) == ESP_OK) {
            sum += raw;
            n_ok++;
        }
    }
    if (!n_ok) return;
    int raw = sum / n_ok;
    int adc_mv = 0;
    if (s_cali_ok && adc_cali_raw_to_voltage(s_cali, raw, &adc_mv) == ESP_OK)
        s_st.mv = adc_mv * DIVIDER_NUM;
    else
        s_st.mv = (raw * 3100 / 4095) * DIVIDER_NUM;

    if (s_st.mv < 2500 || s_st.mv > 4500) {
        s_st.percent = -1;
        s_st.state = BAT_UNKNOWN;
        return;
    }
    int pct = mv_to_percent(s_st.mv);
    if (s_st.percent < 0) s_st.percent = pct;
    else s_st.percent = (s_st.percent * 3 + pct) / 4;
}

void battery_poll(void) {
    if (!s_ready) return;
    poll_charge_pins();
    /* After falling back to the ADC, re-probe the gauge now and then (a cheap
     * version-register read, no scan, at most once per 10 s). */
    if (!s_use_max && s_max_dev) {
        static int64_t last_reprobe_us;
        int64_t t = esp_timer_get_time();
        if (t - last_reprobe_us >= 10000000LL) {
            last_reprobe_us = t;
            uint16_t ver = 0;
            if (max_read_u16(MAX17_VER, &ver) == ESP_OK && ver != 0 && ver != 0xFFFF) {
                s_use_max = true;
                ESP_LOGI(TAG, "MAX1704x responding again; leaving ADC fallback");
            }
        }
    }
    if (s_use_max) poll_max17();
    else poll_adc();

    if (s_st.state == BAT_CHARGING && s_st.percent >= 0 && s_st.percent < 5)
        s_st.percent = 5;
    if (s_st.state == BAT_FULL && s_st.percent >= 0) s_st.percent = 100;
}

void battery_get(bat_status_t *out) {
    if (!out) return;
    *out = s_st;
    if (!s_ready) {
        out->ready = false;
        out->percent = -1;
        out->state = BAT_UNKNOWN;
        out->max17048 = false;
    }
}

const char *battery_state_str(bat_state_t s) {
    switch (s) {
    case BAT_CHARGING: return "chg";
    case BAT_FULL: return "full";
    case BAT_DISCHARGING: return "bat";
    default: return "--";
    }
}

