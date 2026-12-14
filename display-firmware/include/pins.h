#pragma once

#include <Arduino.h>

namespace Pins {
constexpr uint8_t PANEL_MISO = 12;
constexpr uint8_t PANEL_MOSI = 13;
constexpr uint8_t PANEL_SCLK = 14;
constexpr uint8_t PANEL_CS = 15;
constexpr uint8_t PANEL_DC = 2;
constexpr uint8_t TFT_BACKLIGHT = 27;

constexpr uint8_t LDR = 34;
constexpr uint8_t LED_RED = 4;
constexpr uint8_t LED_GREEN = 16;
constexpr uint8_t LED_BLUE = 17;
constexpr uint8_t SPEAKER = 26;

constexpr uint8_t SD_MISO = 19;
constexpr uint8_t SD_MOSI = 23;
constexpr uint8_t SD_SCLK = 18;
constexpr uint8_t SD_CS = 5;
}  // namespace Pins
