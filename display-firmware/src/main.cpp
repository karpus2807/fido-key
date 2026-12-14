#include <Arduino.h>
#include <esp_heap_caps.h>
#include <lvgl.h>

#include "display_actions.h"
#include "display_radio.h"
#include "fidokey_link.h"
#include "fidokey_ui.h"
#include "hardware.h"
#include "pins.h"

namespace {
constexpr uint16_t kWidth = 480;
constexpr uint16_t kHeight = 320;

FidokeyLink controller;
FidokeyUi ui;
bool displaySleeping = false;
bool sw1Pressed = false;
uint32_t sw1PressedAt = 0;
uint32_t bootMs = 0;

static lv_disp_draw_buf_t drawBuffer;
// 2x20-line buffers are ~37.5 KiB and do not fit in static DRAM, so they
// are allocated from the heap in setup(). DMA is not used: TFT_eSPI 2.4.61
// initDMA() aborts if the Arduino SPI bus is already up, and touch shares
// that bus.
constexpr int kBufLines = 20;
lv_color_t *bufA = nullptr;
lv_color_t *bufB = nullptr;

uint32_t perfFlushUsSum = 0;
uint32_t perfFlushUsMax = 0;
uint32_t perfFlushes = 0;
uint32_t perfFrames = 0;
uint32_t perfPixels = 0;
uint32_t perfLastLogMs = 0;

void logPerf(const char *tag) {
  const uint32_t fl = perfFlushes;
  const uint32_t fr = perfFrames;
  lv_mem_monitor_t mon = {};
  lv_mem_monitor(&mon);
  Serial.printf(
      "[PERF] %s frames=%u fps=%u flushes=%u avg_us=%u max_us=%u px=%u free=%u min=%u lvgl_used=%u lvgl_free=%u frag=%u%%\n",
      tag, fr, fr, fl, fl ? static_cast<unsigned>(perfFlushUsSum / fl) : 0,
      perfFlushUsMax, perfPixels,
      static_cast<unsigned>(ESP.getFreeHeap()),
      static_cast<unsigned>(ESP.getMinFreeHeap()),
      static_cast<unsigned>(mon.total_size > mon.free_size ? mon.total_size - mon.free_size : 0),
      static_cast<unsigned>(mon.free_size),
      static_cast<unsigned>(mon.frag_pct));
  perfFlushUsSum = 0;
  perfFlushUsMax = 0;
  perfFlushes = 0;
  perfFrames = 0;
  perfPixels = 0;
}

void flushDisplay(lv_disp_drv_t *driver, const lv_area_t *area, lv_color_t *colors) {
  const uint32_t width = static_cast<uint32_t>(area->x2 - area->x1 + 1);
  const uint32_t height = static_cast<uint32_t>(area->y2 - area->y1 + 1);
  const uint32_t t0 = micros();
  display.startWrite();
  display.setAddrWindow(area->x1, area->y1, width, height);
  display.pushPixels(colors, width * height);
  display.endWrite();
  const uint32_t dt = micros() - t0;
  perfFlushUsSum += dt;
  if (dt > perfFlushUsMax) perfFlushUsMax = dt;
  perfFlushes++;
  perfPixels += width * height;
  if (lv_disp_flush_is_last(driver)) perfFrames++;
  lv_disp_flush_ready(driver);
}

// Official LVGL pointer device. The previous code injected PRESSED/CLICKED
// onto whatever object was under the point (often the label inside a button),
// so button callbacks never ran and the UI looked frozen after first paint.
// Coordinates from TFT_eSPI getTouch() are already calibrated and rotated.
void readTouch(lv_indev_drv_t * /*driver*/, lv_indev_data_t *data) {
  if (displaySleeping) {
    data->state = LV_INDEV_STATE_REL;
    return;
  }
  uint16_t x = 0;
  uint16_t y = 0;
  if (displayReadTouch(&x, &y)) {
    if (x >= kWidth) x = kWidth - 1;
    if (y >= kHeight) y = kHeight - 1;
    data->point.x = static_cast<lv_coord_t>(x);
    data->point.y = static_cast<lv_coord_t>(y);
    data->state = LV_INDEV_STATE_PR;
  } else {
    data->state = LV_INDEV_STATE_REL;
  }
}
}  // namespace

bool displayApproveRequest() { return controller.approve(); }
bool displayRejectRequest() { return controller.reject(); }
void displayReconnect() { controller.reconnect(); }

bool displaySetWifi(bool enabled) { return controller.setWifi(enabled); }
bool displaySetSta(bool enabled) { return controller.setSta(enabled); }
bool displaySetApPassword(const String &password) {
  return controller.setApPassword(password);
}
bool displaySetBle(bool enabled) { return controller.setBle(enabled); }

bool displayScanWifi() { return controller.scanWifi(); }
bool displayScanBle() { return controller.scanBle(); }
bool displayConnectBle(const String &addr) { return controller.connectBle(addr); }
bool displayDisconnectBle(const String &addr) { return controller.disconnectBle(addr); }
bool displayForgetBle(const String &addr) { return controller.forgetBle(addr); }
bool displayForgetWifi(const String &ssid) { return controller.forgetWifi(ssid); }
bool displayBlePair(bool accept) { return controller.blePair(accept); }
bool displayBlePasskey(uint32_t passkey) { return controller.blePasskey(passkey); }

bool displayConnectWifi(const String &ssid, const String &password) {
  return controller.connectWifi(ssid, password);
}

bool displayConnectWifi(const WifiJoin &join) {
  return controller.connectWifi(join);
}

bool displayDisconnectWifi() { return controller.disconnectWifi(); }
bool displayRefresh() { return controller.refresh(); }

bool displayAddTotp(const String &name, const String &secret, const String &kind,
                    int digits, int period, uint64_t counter,
                    const String &issuer, const String &account) {
  return controller.addTotp(name, secret, kind, digits, period, counter, issuer, account);
}

bool displayDeleteTotp(int index) { return controller.deleteTotp(index); }

bool displayTypeOtp(int index) { return controller.typeOtp(index); }

bool displaySetTypeEnter(bool enabled) { return controller.setTypeEnter(enabled); }

bool displayChangePin(const String &oldPin, const String &newPin) {
  return controller.changePin(oldPin, newPin);
}

bool displaySetPin(const String &newPin) { return controller.setPin(newPin); }

bool displaySetDspWifi(bool enabled) { return displayRadioSetWifi(enabled); }
bool displaySetDspBle(bool enabled) { return displayRadioSetBle(enabled); }
bool displayDspScanWifi() { return displayRadioScanWifi(); }
bool displayDspConnectWifi(const String &ssid, const String &password) {
  return displayRadioConnectWifi(ssid, password);
}
bool displayDspDisconnectWifi() { return displayRadioDisconnectWifi(); }
bool displaySetDspAp(bool enabled) { return displayRadioSetAp(enabled); }
bool displaySetDspApPassword(const String &password) {
  return displayRadioSetApPassword(password);
}

void fidokeyMainTask(void *);

void setup() {
  // Active-low RGB: HIGH is off. Claim the pins before Serial or TFT init.
  pinMode(Pins::LED_RED, OUTPUT);
  pinMode(Pins::LED_GREEN, OUTPUT);
  pinMode(Pins::LED_BLUE, OUTPUT);
  digitalWrite(Pins::LED_RED, HIGH);
  digitalWrite(Pins::LED_GREEN, HIGH);
  digitalWrite(Pins::LED_BLUE, HIGH);

  Serial.begin(115200);
  bootMs = millis();
  Serial.println("[BOOT] hardware");
  pinMode(0, INPUT_PULLUP);
  hardwareBegin();

  Serial.println("[BOOT] controller UART");
  controller.begin();

  Serial.println("[BOOT] display radios (off until toggled)");
  displayRadioBegin();

  Serial.println("[BOOT] lvgl");
  lv_init();
  display.setSwapBytes(true);
  const size_t bufBytes = sizeof(lv_color_t) * kWidth * kBufLines;
  bufA = static_cast<lv_color_t *>(heap_caps_malloc(bufBytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
  bufB = static_cast<lv_color_t *>(heap_caps_malloc(bufBytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
  if (!bufA || !bufB) {
    Serial.printf("[PERF] draw buffer alloc failed a=%p b=%p free=%u\n", bufA, bufB,
                  static_cast<unsigned>(ESP.getFreeHeap()));
    // Prefer a single buffer over hanging with no UI.
    if (!bufA) bufA = bufB;
    bufB = nullptr;
    if (!bufA) {
      Serial.println("[PERF] no draw buffer, halt");
      while (true) delay(1000);
    }
  }
  lv_disp_draw_buf_init(&drawBuffer, bufA, bufB, kWidth * kBufLines);

  static lv_disp_drv_t displayDriver;
  lv_disp_drv_init(&displayDriver);
  displayDriver.hor_res = kWidth;
  displayDriver.ver_res = kHeight;
  displayDriver.flush_cb = flushDisplay;
  displayDriver.draw_buf = &drawBuffer;
  displayDriver.antialiasing = 0;
  lv_disp_drv_register(&displayDriver);

  static lv_indev_drv_t indevDriver;
  lv_indev_drv_init(&indevDriver);
  indevDriver.type = LV_INDEV_TYPE_POINTER;
  indevDriver.read_cb = readTouch;
  lv_indev_drv_register(&indevDriver);
  Serial.println("[BOOT] display + touch ready");

  ui.begin();
  Serial.println("[BOOT] ready");
  controller.sendReady();
  Serial.printf("[PERF] opt core=%u spi=80MHz buf=20x2 delay=0 refr=16\n",
                static_cast<unsigned>(xPortGetCoreID()));
  perfLastLogMs = millis();

  // Arduino-ESP32 1.0.6 creates loopTask with an 8 KiB stack from sdkconfig.h,
  // and -DCONFIG_ARDUINO_LOOP_STACK_SIZE is overridden by that header. The
  // 30-account FidokeyState plus LVGL does not fit there, so the real work
  // runs on a dedicated 24 KiB task.
  if (xTaskCreatePinnedToCore(fidokeyMainTask, "fkloop", 24576, nullptr, 1,
                              nullptr, 1) != pdPASS) {
    Serial.println("[BOOT] fkloop task create failed");
  }
}

void fidokeyMainTask(void *) {
  for (;;) {
  controller.loop();
  displayRadioLoop();

  // Ignore SW1 during boot so a floating/boot-strap glitch does not sleep
  // the panel the moment the first frame appears.
  const bool sw1Ready = (millis() - bootMs) > 2000;
  const bool pressed = sw1Ready && digitalRead(0) == LOW;
  if (pressed && !sw1Pressed) sw1PressedAt = millis();
  if (!pressed && sw1Pressed) {
    const uint32_t held = millis() - sw1PressedAt;
    if (held >= 1500) {
      controller.setWifi(false);
      controller.setBle(false);
    }
    if (held >= 50) {
      displaySleeping = !displaySleeping;
      setDisplayBrightness(displaySleeping ? 0 : -1);
    }
  }
  sw1Pressed = pressed;

  static FidokeyState snap;
  static uint32_t copiedRev = 0xFFFFFFFFu;
  const uint32_t rev = controller.statusRev();
  if (rev != copiedRev) {
    if (controller.snapshotInto(snap)) copiedRev = rev;
  }
  if ((snap.resetCountdown >= 0 || snap.pending) && displaySleeping) {
    displaySleeping = false;
    setDisplayBrightness(-1);
  }
  if (controller.takeResetComplete()) {
    snap.resetComplete = true;
    if (displaySleeping) {
      displaySleeping = false;
      setDisplayBrightness(-1);
    }
    ui.showResetComplete();
  }
  const uint32_t now = millis();
  if (!displaySleeping) {
    ui.loop(snap);
    // The toast text was handed to the UI; do not replay it on every loop.
    if (!snap.notice.isEmpty()) snap.notice.clear();
    static uint32_t lastLvglMs = 0;
    if ((uint32_t)(now - lastLvglMs) >= 5) {
      lastLvglMs = now;
      lv_timer_handler();
    }
  }
  hardwareLoop();
  if ((uint32_t)(now - perfLastLogMs) >= 1000) {
    perfLastLogMs = now;
    logPerf("tick");
    static uint8_t linkLogDivider = 0;
    if (++linkLogDivider >= 10) {   // every ~10 s
      linkLogDivider = 0;
      const FidokeyLinkStats st = controller.stats();
      Serial.printf("[LINK] stats ok=%u dropped=%u oversize=%u garbage=%u parse=%u overrun=%u framing=%u timeouts=%u txfail=%u\n",
                    static_cast<unsigned>(st.framesOk), static_cast<unsigned>(st.framesDropped),
                    static_cast<unsigned>(st.oversize), static_cast<unsigned>(st.garbage),
                    static_cast<unsigned>(st.parseErrors), static_cast<unsigned>(st.overruns),
                    static_cast<unsigned>(st.framingErrors), static_cast<unsigned>(st.linkTimeouts),
                    static_cast<unsigned>(st.txFailures));
    }
  }
    // Block for one tick so IDLE1 runs (yield() only switches to equal/higher
    // priority tasks and would starve the idle task / task WDT).
    vTaskDelay(1);
  }
}

void loop() {
  vTaskDelay(pdMS_TO_TICKS(1000));
}
