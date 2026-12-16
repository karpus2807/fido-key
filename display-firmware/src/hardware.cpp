#include "hardware.h"

#include <Preferences.h>
#include <driver/adc.h>

#include "pins.h"

TFT_eSPI display = TFT_eSPI();

namespace {
Preferences prefs;
bool autoEnabled = true;
bool brightnessOverridden = false;  // sleep / forced off
int manualBrightness = 200;
int appliedBrightness = 200;
int ldrRaw = 0;
// Hard-coded from Ajay's measured range: raw rises in the dark
// (900) and falls to 0 in bright light. Invert stays on, so 900 -> PWM
// floor 70 and 0 -> 255. Values outside 0..900 are clamped.
constexpr bool kLdrInvert = true;
constexpr int kLdrDarkRaw = 900;
constexpr int kLdrBrightRaw = 0;
constexpr int kLdrLo = (kLdrDarkRaw < kLdrBrightRaw) ? kLdrDarkRaw : kLdrBrightRaw;
constexpr int kLdrHi = (kLdrDarkRaw > kLdrBrightRaw) ? kLdrDarkRaw : kLdrBrightRaw;
int sensitivity = 5;  // 1 = low, 10 = high
float filteredTarget = 200.0f;
uint32_t lastAdjustMs = 0;
uint32_t lastLdrLogMs = 0;

// Display RGB LED (Sunton GPIO 4/16/17, common-anode / active-low).
// Pattern timing lives on the S3; this board only applies pin values.
// Idle must be a solid GPIO HIGH, not a 100% PWM duty, so a stuck LEDC
// channel cannot leave a channel glowing.
uint8_t ledLastR = 0, ledLastG = 0, ledLastB = 0;
bool ledPwmAttached = false;
int ldrSessionLo = 4095;
int ldrSessionHi = 0;
bool ldrSessionSeeded = false;

void persistSettings() {
  if (!prefs.begin("fidokey", false)) return;
  prefs.putBool("auto_br", autoEnabled);
  prefs.putUChar("br", static_cast<uint8_t>(manualBrightness));
  prefs.putUChar("ldr_sens", static_cast<uint8_t>(sensitivity));
  prefs.end();
}

void applyPwm(int value) {
  value = constrain(value, 0, 255);
  appliedBrightness = value;
  ledcWrite(4, value);
}

void holdLedOffPins() {
  // Active-low: HIGH is fully off. Detach PWM first so the pin is a
  // plain GPIO and cannot float at a partial duty.
  for (const uint8_t pin : {Pins::LED_RED, Pins::LED_GREEN, Pins::LED_BLUE}) {
    if (ledPwmAttached) ledcDetachPin(pin);
    pinMode(pin, OUTPUT);
    digitalWrite(pin, HIGH);
  }
  ledPwmAttached = false;
  ledLastR = ledLastG = ledLastB = 0;
}

void attachLedPwm() {
  if (ledPwmAttached) return;
  for (const int channel : {0, 1, 2}) {
    const uint8_t pin = channel == 0 ? Pins::LED_RED : channel == 1 ? Pins::LED_GREEN : Pins::LED_BLUE;
    pinMode(pin, OUTPUT);
    digitalWrite(pin, HIGH);
    ledcSetup(channel, 5000, 8);
    ledcAttachPin(pin, channel);
    ledcWrite(channel, 255);
  }
  ledPwmAttached = true;
}

void configureLed() {
  holdLedOffPins();
  ledcSetup(4, 5000, 8);
  ledcAttachPin(Pins::TFT_BACKLIGHT, 4);
}

int readLdrAveraged() {
  // GPIO34 is ADC1_CH6, so sampling stays valid if display Wi-Fi is running.
  uint32_t sum = 0;
  int samples = 0;
  for (int i = 0; i < 4; i++) {
    const int raw = adc1_get_raw(ADC1_CHANNEL_6);
    if (raw >= 0) {
      sum += raw;
      samples++;
    }
  }
  if (samples == 0) {
    ldrRaw = analogRead(Pins::LDR);
    return ldrRaw;
  }
  ldrRaw = static_cast<int>(sum / samples);
  return ldrRaw;
}

void sampleLdr() {
  const int raw = readLdrAveraged();
  if (!ldrSessionSeeded) {
    ldrSessionLo = raw;
    ldrSessionHi = raw;
    ldrSessionSeeded = true;
  } else {
    if (raw < ldrSessionLo) ldrSessionLo = raw;
    if (raw > ldrSessionHi) ldrSessionHi = raw;
  }
}

int targetFromRaw(int raw) {
  const int lo = kLdrLo;
  const int hi = kLdrHi;
  const int clipped = constrain(raw, lo, hi);
  const int source = kLdrInvert ? (lo + hi - clipped) : clipped;
  float t = (hi == lo) ? 0.5f : (static_cast<float>(source - lo) / static_cast<float>(hi - lo));
  // Sensitivity 1..10: low = gentler contrast around mid, high = fuller span.
  // Endpoints still clamp to PWM 70 (raw 900) and 255 (raw 0).
  const float gain = 0.55f + (static_cast<float>(sensitivity) / 10.0f) * 1.00f;
  t = 0.5f + (t - 0.5f) * gain;
  t = constrain(t, 0.0f, 1.0f);
  return static_cast<int>(70.0f + t * (255.0f - 70.0f) + 0.5f);
}

float alphaForSensitivity() {
  return 0.12f + (static_cast<float>(sensitivity - 1) / 9.0f) * 0.50f;
}

int slewForSensitivity() {
  return 6 + static_cast<int>((static_cast<float>(sensitivity - 1) / 9.0f) * 30.0f + 0.5f);
}

void updateAutoBrightness(bool force) {
  if (!autoEnabled || brightnessOverridden) return;
  if (ledLastR || ledLastG || ledLastB) return;
  const int raw = ldrRaw;
  const int target = targetFromRaw(raw);
  if (force) filteredTarget = static_cast<float>(target);
  else filteredTarget += alphaForSensitivity() * (static_cast<float>(target) - filteredTarget);
  const int want = constrain(static_cast<int>(filteredTarget + 0.5f), 70, 255);
  if (!force && abs(want - appliedBrightness) < 3) return;
  int next = appliedBrightness;
  const int step = force ? 255 : slewForSensitivity();
  if (want > next) next = min(want, next + step);
  else next = max(want, next - step);
  applyPwm(next);
}

}  // namespace

void hardwareBegin() {
  // Off before any other peripheral can claim GPIO 4/16/17.
  holdLedOffPins();
  pinMode(Pins::TFT_BACKLIGHT, OUTPUT);
  digitalWrite(Pins::TFT_BACKLIGHT, LOW);
  display.init();
  display.setRotation(1);
  // Raw ranges from the panel. Flag 3 = rotate | invert_x: landscape X was
  // mirrored (left taps hit the right side) while Y was already correct.
  uint16_t calibration[5] = {145, 3788, 271, 3535, 3};
  display.setTouch(calibration);
  configureLed();
  setRgbLed(0, 0, 0);

  pinMode(Pins::LDR, INPUT);
  analogSetWidth(12);
  analogSetPinAttenuation(Pins::LDR, ADC_11db);
  adc1_config_width(ADC_WIDTH_BIT_12);
  adc1_config_channel_atten(ADC1_CHANNEL_6, ADC_ATTEN_DB_11);
  adc1_get_raw(ADC1_CHANNEL_6);
  adc1_get_raw(ADC1_CHANNEL_6);
  analogRead(Pins::LDR);

  if (prefs.begin("fidokey", true)) {
    autoEnabled = prefs.getBool("auto_br", true);
    manualBrightness = prefs.getUChar("br", 200);
    sensitivity = constrain(static_cast<int>(prefs.getUChar("ldr_sens", 5)), 1, 10);
    prefs.end();
  }
  sampleLdr();
  if (autoEnabled) {
    filteredTarget = static_cast<float>(targetFromRaw(ldrRaw));
    applyPwm(static_cast<int>(filteredTarget + 0.5f));
  } else {
    filteredTarget = static_cast<float>(manualBrightness);
    applyPwm(manualBrightness);
  }
  Serial.printf("[LED] idle off: GPIO 4/16/17 held HIGH (active-low). "
                "USB/CH340 power LED is hardware and stays on.\n");
  Serial.printf("[LDR] raw=%d pwm=%d target=%d lo=%d hi=%d inv=%d auto=%d (boot)\n",
                ldrRaw, appliedBrightness, static_cast<int>(filteredTarget + 0.5f),
                kLdrLo, kLdrHi, kLdrInvert ? 1 : 0, autoEnabled ? 1 : 0);
  digitalWrite(Pins::TFT_BACKLIGHT, HIGH);
}

void hardwareLoop() {
  const uint32_t now = millis();

  // Keep sampling the LDR even when auto brightness is off so the Settings
  // debug view can show a live raw range.
  if ((uint32_t)(now - lastAdjustMs) >= 80) {
    lastAdjustMs = now;
    if (!(ledLastR || ledLastG || ledLastB)) sampleLdr();
    if (!brightnessOverridden && autoEnabled) updateAutoBrightness(false);
  }
  if (!brightnessOverridden && !autoEnabled) {
    if (appliedBrightness != manualBrightness) applyPwm(manualBrightness);
  }
  if ((uint32_t)(now - lastLdrLogMs) >= 30000) {   // SUR-61: was every 1 s (serial spam)
    lastLdrLogMs = now;
    Serial.printf("[LDR] raw=%d min=%d max=%d pwm=%d target=%d lo=%d hi=%d inv=%d sens=%d led=%d auto=%d\n",
                  ldrRaw, ldrSessionSeeded ? ldrSessionLo : ldrRaw,
                  ldrSessionSeeded ? ldrSessionHi : ldrRaw, appliedBrightness,
                  static_cast<int>(filteredTarget + 0.5f),
                  kLdrLo, kLdrHi, kLdrInvert ? 1 : 0, sensitivity,
                  (ledLastR || ledLastG || ledLastB) ? 1 : 0,
                  autoEnabled ? 1 : 0);
  }
}

void setRgbLed(uint8_t r, uint8_t g, uint8_t b) {
  // Active-low: duty 255 is off, 0 is full on. At idle, drop PWM and hold
  // the pins HIGH so "off" cannot depend on a LEDC channel.
  if (r == 0 && g == 0 && b == 0) {
    if (ledLastR || ledLastG || ledLastB || ledPwmAttached) {
      holdLedOffPins();
      Serial.println("[LED] off (GPIO 4/16/17 HIGH)");
    } else {
      holdLedOffPins();
    }
    return;
  }
  attachLedPwm();
  ledLastR = r;
  ledLastG = g;
  ledLastB = b;
  ledcWrite(0, 255 - r);
  ledcWrite(1, 255 - g);
  ledcWrite(2, 255 - b);
  Serial.printf("[LED] pwm r=%u g=%u b=%u duty=%u,%u,%u\n", r, g, b,
                255 - r, 255 - g, 255 - b);
}

void ledOff() { setRgbLed(0, 0, 0); }

bool ledIsLit() { return ledLastR || ledLastG || ledLastB; }

void playBootTone() {
  ledcSetup(3, 2000, 8);
  ledcAttachPin(Pins::SPEAKER, 3);
  for (const int note : {523, 659, 784}) {
    ledcWriteTone(3, note);
    ledcWrite(3, 100);
    delay(55);
  }
  ledcWrite(3, 0);
  ledcDetachPin(Pins::SPEAKER);
}

void setDisplayBrightness(int brightness) {
  if (brightness < 0) {
    brightnessOverridden = false;
    if (autoEnabled) {
      lastAdjustMs = 0;
      if (!(ledLastR || ledLastG || ledLastB)) sampleLdr();
      updateAutoBrightness(true);
    } else {
      applyPwm(manualBrightness);
    }
    return;
  }
  if (brightness == 0) {
    brightnessOverridden = true;
    applyPwm(0);
    return;
  }
  brightnessOverridden = false;
  manualBrightness = constrain(brightness, 20, 255);
  // Manual PWM is applied only when auto is off, so a stored slider value
  // cannot pin the backlight while the LDR is in control.
  if (!autoEnabled) applyPwm(manualBrightness);
  persistSettings();
}

void setAutoBrightness(bool enabled) {
  autoEnabled = enabled;
  brightnessOverridden = false;
  if (!enabled) {
    applyPwm(manualBrightness);
  } else {
    lastAdjustMs = 0;
    updateAutoBrightness(true);
  }
  persistSettings();
}

void setLdrSensitivity(int value) {
  sensitivity = constrain(value, 1, 10);
  persistSettings();
  if (autoEnabled && !brightnessOverridden) {
    lastAdjustMs = 0;
    updateAutoBrightness(true);
  }
}

int ldrSensitivity() { return sensitivity; }

bool autoBrightnessEnabled() { return autoEnabled; }

int currentBrightness() { return appliedBrightness; }

int lastLdrRaw() { return ldrRaw; }

int ldrSessionMin() { return ldrSessionSeeded ? ldrSessionLo : ldrRaw; }

int ldrSessionMax() { return ldrSessionSeeded ? ldrSessionHi : ldrRaw; }

void ldrResetSessionRange() {
  ldrSessionSeeded = false;
  ldrSessionLo = 4095;
  ldrSessionHi = 0;
  Serial.println("[LDR] session min/max reset");
}

bool displayReadTouch(uint16_t *x, uint16_t *y) {
  if (!x || !y) return false;
  uint16_t rawX = 0;
  uint16_t rawY = 0;
  // Threshold 600 matches the vendor ST7796 + XPT2046 demo. The previous
  // value of 150 treated noise as a press and left LVGL stuck "down".
  if (!display.getTouch(&rawX, &rawY, 600)) return false;
  *x = rawX;
  *y = rawY;
  return true;
}
