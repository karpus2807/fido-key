#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_master.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SSD1306_WIDTH  128
#define SSD1306_HEIGHT 64

typedef struct {
    int sda_gpio;
    int scl_gpio;
    uint8_t addr; /* usually 0x3C */
    uint32_t clk_hz;
} ssd1306_cfg_t;

esp_err_t ssd1306_init(const ssd1306_cfg_t *cfg);
void ssd1306_deinit(void);
bool ssd1306_ready(void);
/* Shared I2C bus for OLED + MAX17048 (NULL if OLED not up). */
i2c_master_bus_handle_t ssd1306_bus(void);

void ssd1306_clear(void);
void ssd1306_fill(bool on);
void ssd1306_show(void);
void ssd1306_set_contrast(uint8_t contrast);
void ssd1306_pixel(int x, int y, bool on);
void ssd1306_hline(int x, int y, int w, bool on);
void ssd1306_vline(int x, int y, int h, bool on);
void ssd1306_rect(int x, int y, int w, int h, bool on, bool fill);
void ssd1306_char(int x, int y, char c, bool on);
void ssd1306_text(int x, int y, const char *s, bool on);
void ssd1306_text_centered(int y, const char *s, bool on);

#ifdef __cplusplus
}
#endif
