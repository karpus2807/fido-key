#include "ds3231.h"

#include <string.h>
#include <time.h>

#include "driver/i2c_master.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "i2c_bus.h"
#include "totp.h"

static const char *TAG = "ds3231";
#define DS3231_ADDR     0x68
#define DS3231_SDA_GPIO I2C0_SDA_GPIO
#define DS3231_SCL_GPIO I2C0_SCL_GPIO
#define REG_SEC         0x00
#define REG_CTRL        0x0E
#define REG_STAT        0x0F

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static bool s_ok;

static uint8_t bcd2bin(uint8_t v) { return (uint8_t)((v >> 4) * 10 + (v & 0x0F)); }
static uint8_t bin2bcd(uint8_t v) { return (uint8_t)(((v / 10) << 4) | (v % 10)); }

static esp_err_t rd(uint8_t reg, uint8_t *buf, size_t n) {
    if (!i2c_bus_lock(s_bus, 300)) return ESP_ERR_TIMEOUT;
    esp_err_t e = i2c_master_transmit_receive(s_dev, &reg, 1, buf, n, 150);
    i2c_bus_unlock(s_bus);
    return e;
}

static esp_err_t wr(const uint8_t *buf, size_t n) {
    if (!i2c_bus_lock(s_bus, 300)) return ESP_ERR_TIMEOUT;
    esp_err_t e = i2c_master_transmit(s_dev, buf, n, 150);
    i2c_bus_unlock(s_bus);
    return e;
}

/* Portable UTC tm → unix (avoids TZ races with IST display). */
static time_t tm_to_unix_utc(struct tm *tm) {
    static const int mdays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int y = tm->tm_year + 1900;
    int m = tm->tm_mon; /* 0-11 */
    int d = tm->tm_mday;
    if (y < 1970 || m < 0 || m > 11 || d < 1) return (time_t)-1;

    int64_t days = 0;
    for (int yy = 1970; yy < y; yy++) {
        days += 365 + ((yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0)) ? 1 : 0);
    }
    for (int mm = 0; mm < m; mm++) {
        days += mdays[mm];
        if (mm == 1 && (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))) days++;
    }
    days += d - 1;
    return (time_t)(days * 86400LL + tm->tm_hour * 3600LL + tm->tm_min * 60LL + tm->tm_sec);
}

static void unix_to_tm_utc(time_t t, struct tm *out) {
    gmtime_r(&t, out);
}

esp_err_t ds3231_init(void) {
    s_ok = false;
    if (s_dev) {
        (void)i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
    }

    if (!s_bus) {
        /* I2C0 is shared (ATECC608B on 0x60), created once in i2c_bus.c. */
        s_bus = i2c_bus0_get();
        if (!s_bus) {
            ESP_LOGW(TAG, "I2C bus SDA%d/SCL%d failed — RTC skipped",
                     DS3231_SDA_GPIO, DS3231_SCL_GPIO);
            return ESP_FAIL;
        }
    }

    if (i2c_bus_probe(s_bus, DS3231_ADDR) != ESP_OK) {
        ESP_LOGW(TAG, "not found at 0x%02x — RTC skipped until the module is fitted",
                 DS3231_ADDR);
        return ESP_ERR_NOT_FOUND;
    }

    i2c_device_config_t dev = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = DS3231_ADDR,
        .scl_speed_hz = 100000,
    };
    if (i2c_master_bus_add_device(s_bus, &dev, &s_dev) != ESP_OK) {
        ESP_LOGW(TAG, "failed to add DS3231 on the I2C bus");
        return ESP_FAIL;
    }

    /* Enable oscillator on VCC; keep SQW disabled (battery-backed). */
    uint8_t ctrl[2] = {REG_CTRL, 0x04}; /* INTCN=1, EOSC=0 */
    (void)wr(ctrl, 2);

    s_ok = true;
    ESP_LOGI(TAG, "ready @ 0x%02x (UTC CMOS)", DS3231_ADDR);
    return ESP_OK;
}

bool ds3231_ready(void) { return s_ok; }

bool ds3231_osf_set(void) {
    if (!s_ok) return true; /* treat missing as lost */
    /* Status JSON is built often: cache the OSF bit for 5 s to keep I2C out of
     * the hot status path. */
    static int64_t cached_us = -1;
    static bool cached_osf = true;
    int64_t now = esp_timer_get_time();
    if (cached_us >= 0 && now - cached_us < 5000000LL) return cached_osf;
    uint8_t st = 0;
    if (rd(REG_STAT, &st, 1) != ESP_OK) return true;
    cached_osf = (st & 0x80) != 0;
    cached_us = now;
    return cached_osf;
}

const char *ds3231_cell_status(void) {
    if (!s_ok) return "missing";
    return ds3231_osf_set() ? "time_lost" : "ok";
}

esp_err_t ds3231_get_unix(int64_t *unix_sec) {
    if (!s_ok || !unix_sec) return ESP_ERR_INVALID_STATE;

    uint8_t r[7];
    if (rd(REG_SEC, r, 7) != ESP_OK) return ESP_FAIL;

    if (ds3231_osf_set()) {
        ESP_LOGW(TAG, "OSF set — time unreliable until SNTP/manual set (fit coin cell)");
        return ESP_ERR_INVALID_STATE;
    }

    /* Reject invalid BCD digits (e.g. 0x1A) instead of decoding them as 20. */
    for (int i = 0; i < 7; i++) {
        if (i == 3) continue; /* day-of-week */
        uint8_t v = r[i];
        if (i == 0) v &= 0x7F;
        if (i == 2) v &= 0x3F;
        if (i == 4) v &= 0x3F;
        if (i == 5) v &= 0x1F;
        if ((v & 0x0F) > 9 || (v >> 4) > 9) return ESP_ERR_INVALID_RESPONSE;
    }

    struct tm tm = {0};
    tm.tm_sec = bcd2bin(r[0] & 0x7F);
    tm.tm_min = bcd2bin(r[1] & 0x7F);
    /* Force 24h: bit6=12/24, bit5=AM/PM or 20hrs */
    uint8_t hr = r[2];
    if (hr & 0x40) {
        uint8_t h12 = bcd2bin(hr & 0x1F);
        bool pm = (hr & 0x20) != 0;
        if (h12 == 12) h12 = 0;
        tm.tm_hour = h12 + (pm ? 12 : 0);
    } else {
        tm.tm_hour = bcd2bin(hr & 0x3F);
    }
    tm.tm_mday = bcd2bin(r[4] & 0x3F);
    tm.tm_mon = bcd2bin(r[5] & 0x1F) - 1;
    /* Lab convention: year register = 00–99 → 2000–2099 (UTC). */
    tm.tm_year = (2000 + bcd2bin(r[6])) - 1900;

    if (tm.tm_sec > 59 || tm.tm_min > 59 || tm.tm_hour > 23 ||
        tm.tm_mday < 1 || tm.tm_mday > 31 || tm.tm_mon < 0 || tm.tm_mon > 11)
        return ESP_ERR_INVALID_RESPONSE;

    time_t t = tm_to_unix_utc(&tm);
    if (t < 1700000000) return ESP_ERR_INVALID_STATE;
    *unix_sec = (int64_t)t;
    return ESP_OK;
}

esp_err_t ds3231_set_unix(int64_t unix_sec) {
    if (!s_ok) return ESP_ERR_INVALID_STATE;
    if (unix_sec < 1700000000) return ESP_ERR_INVALID_ARG;

    struct tm tm;
    unix_to_tm_utc((time_t)unix_sec, &tm);

    uint8_t buf[8];
    buf[0] = REG_SEC;
    buf[1] = bin2bcd((uint8_t)tm.tm_sec);
    buf[2] = bin2bcd((uint8_t)tm.tm_min);
    buf[3] = bin2bcd((uint8_t)tm.tm_hour); /* 24h, bit6=0 */
    int wday = tm.tm_wday == 0 ? 7 : tm.tm_wday; /* DS3231 1=Sun..7=Sat often; use 1-7 */
    if (wday < 1) wday = 1;
    buf[4] = bin2bcd((uint8_t)wday);
    buf[5] = bin2bcd((uint8_t)tm.tm_mday);
    buf[6] = bin2bcd((uint8_t)(tm.tm_mon + 1)) | 0x80; /* century=2000 */
    buf[7] = bin2bcd((uint8_t)(tm.tm_year % 100));

    if (wr(buf, 8) != ESP_OK) return ESP_FAIL;

    /* Clear oscillator-stop flag after a good write. */
    uint8_t st = 0;
    if (rd(REG_STAT, &st, 1) == ESP_OK) {
        uint8_t clr[2] = {REG_STAT, (uint8_t)(st & ~0x80)};
        (void)wr(clr, 2);
    }

    ESP_LOGI(TAG, "CMOS saved unix=%lld (UTC)", (long long)unix_sec);
    return ESP_OK;
}

esp_err_t ds3231_apply_to_system(void) {
    if (!s_ok) return ESP_ERR_INVALID_STATE;
    int64_t u = 0;
    esp_err_t e = ds3231_get_unix(&u);
    if (e != ESP_OK) return e;
    e = totp_time_set_unix_from_rtc(u);
    if (e == ESP_OK) ESP_LOGI(TAG, "restored system time from CMOS unix=%lld", (long long)u);
    return e;
}
