#pragma once

#include <TFT_eSPI.h>

void hardwareBegin();
void hardwareLoop();
void setRgbLed(uint8_t r, uint8_t g, uint8_t b);
void ledOff();
bool ledIsLit();
void playBootTone();
void setDisplayBrightness(int brightness);
void setAutoBrightness(bool enabled);
bool autoBrightnessEnabled();
void setLdrSensitivity(int value);
int ldrSensitivity();
int currentBrightness();
int lastLdrRaw();
int ldrSessionMin();
int ldrSessionMax();
void ldrResetSessionRange();
bool displayReadTouch(uint16_t *x, uint16_t *y);
extern TFT_eSPI display;
