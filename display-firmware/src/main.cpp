#include <Arduino.h>
#include <esp_bt.h>
#include <esp_heap_caps.h>
#include <lvgl.h>

#include "display_actions.h"
#include "display_radio.h"
#include "fidokey_link.h"
#include "fidokey_ui.h"
#include "hardware.h"
#include "pins.h"

extern TaskHandle_t g_fkrxTask;   // fidokey_link.cpp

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
TaskHandle_t g_fkloopTask = nullptr;
lv_color_t *bufA = nullptr;
lv_color_t *bufB = nullptr;

uint32_t perfFlushUsSum = 0;
uint32_t perfFlushUsMax = 0;
uint32_t perfFlushes = 0;
uint32_t perfFrames = 0;
uint32_t perfPixels = 0;
uint32_t perfLastLogMs = 0;
uint32_t perfLoopGapMax = 0;

void logPerf(const char *tag) {
  const uint32_t fl = perfFlushes;
  const uint32_t fr = perfFrames;
  lv_mem_monitor_t mon = {};
  lv_mem_monitor(&mon);
  Serial.printf(
      "[PERF] %s frames=%u fps=%u flushes=%u avg_us=%u max_us=%u px=%u free=%u min=%u maxblk=%u lvgl_used=%u lvgl_free=%u frag=%u%%\n",
      tag, fr, fr, fl, fl ? static_cast<unsigned>(perfFlushUsSum / fl) : 0,
      perfFlushUsMax, perfPixels,
      static_cast<unsigned>(ESP.getFreeHeap()),
      static_cast<unsigned>(ESP.getMinFreeHeap()),
      static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)),
      static_cast<unsigned>(mon.total_size > mon.free_size ? mon.total_size - mon.free_size : 0),
      static_cast<unsigned>(mon.free_size),
      static_cast<unsigned>(mon.frag_pct));
  Serial.printf("[PERF] loop max_gap_ms=%u\n", static_cast<unsigned>(perfLoopGapMax));
  perfLoopGapMax = 0;
  static uint32_t lastStackLog = 0;
  if (millis() - lastStackLog > 30000u) {   // stack high-water marks (bytes left) every 30 s
    lastStackLog = millis();
    Serial.printf("[STACK] fkloop_free=%u fkrx_free=%u\n",
                  g_fkloopTask ? static_cast<unsigned>(uxTaskGetStackHighWaterMark(g_fkloopTask)) : 0u,
                  g_fkrxTask ? static_cast<unsigned>(uxTaskGetStackHighWaterMark(g_fkrxTask)) : 0u);
  }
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
#ifdef FK_TEST_SIM
// Test build only: serial-injected touch (T x y ms, D x1 y1 x2 y2 ms).
volatile bool simActive = false;
uint32_t simStart = 0, simDur = 0;
int simX1 = 0, simY1 = 0, simX2 = 0, simY2 = 0;
#endif

// Touch debounce: the XPT2046 pressure reading drops out for a sample or two
// in the middle of a tap, and its last sample on lift-off is noisy. A dropout
// shorter than kTouchHoldMs keeps the previous (good) point pressed, so LVGL
// sees one clean press/release instead of a press, a phantom release and
// maybe a scroll.
constexpr uint32_t kTouchHoldMs = 45;

void readTouch(lv_indev_drv_t * /*driver*/, lv_indev_data_t *data) {
  static uint32_t lastPressMs = 0;
  static bool wasPressed = false;
  static lv_coord_t lastX = 0, lastY = 0;
  if (displaySleeping) {
    data->state = LV_INDEV_STATE_REL;
    wasPressed = false;
    return;
  }
  uint16_t x = 0;
  uint16_t y = 0;
  bool pressed = false;
#ifdef FK_TEST_SIM
  if (simActive) {
    const uint32_t t = millis() - simStart;
    if (t < simDur) {
      const int px = simX1 + (simX2 - simX1) * static_cast<int>(t) / static_cast<int>(simDur ? simDur : 1);
      const int py = simY1 + (simY2 - simY1) * static_cast<int>(t) / static_cast<int>(simDur ? simDur : 1);
      x = static_cast<uint16_t>(px);
      y = static_cast<uint16_t>(py);
      pressed = true;
    } else {
      simActive = false;
    }
  } else
#endif
  pressed = displayReadTouch(&x, &y);
  const uint32_t now = millis();
  if (pressed) {
    if (x >= kWidth) x = kWidth - 1;
    if (y >= kHeight) y = kHeight - 1;
    lastX = static_cast<lv_coord_t>(x);
    lastY = static_cast<lv_coord_t>(y);
    lastPressMs = now;
    wasPressed = true;
    data->point.x = lastX;
    data->point.y = lastY;
    data->state = LV_INDEV_STATE_PR;
  } else if (wasPressed && (uint32_t)(now - lastPressMs) < kTouchHoldMs) {
    data->point.x = lastX;
    data->point.y = lastY;
    data->state = LV_INDEV_STATE_PR;
  } else {
    wasPressed = false;
    data->state = LV_INDEV_STATE_REL;
  }
}
}  // namespace

#ifdef FK_TEST_SIM
void uiSimPage(int page);
#endif

extern "C" void fidokeyLvAssert(const char *file, int line) {
  // No heap use here: the heap is probably exhausted.
  ets_printf("[LVGL] assert %s:%d free=%u min=%u maxblk=%u -> abort/reboot\n",
             file ? file : "?", line, static_cast<unsigned>(ESP.getFreeHeap()),
             static_cast<unsigned>(ESP.getMinFreeHeap()),
             static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)));
  abort();
}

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

#ifdef FK_TEST_SIM
// Test build: never send a real type request (it would type a real code on
// the PC). Pretend the S3 answered "Code typed" after 600 ms.
volatile uint32_t simNoticeAt = 0;
bool displayTypeOtp(int index) {
  Serial.printf("[SIM] otp_type idx=%d suppressed (not sent to S3)\n", index);
  simNoticeAt = millis() + 600;
  return true;
}
#else
bool displayTypeOtp(int index) { return controller.typeOtp(index); }
#endif

bool displaySetTypeEnter(bool enabled) { return controller.setTypeEnter(enabled); }

bool displayChangePin(const String &oldPin, const String &newPin) {
  return controller.changePin(oldPin, newPin);
}

bool displaySetPin(const String &newPin) { return controller.setPin(newPin); }

bool displayUnlock(const char *pin) { return controller.unlock(pin); }
bool displayLockKey() { return controller.lockKey(); }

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
  {
    // Classic Bluetooth is never used on this board (its own "DSP" radio is BLE
    // only), but Arduino 1.0.6 keeps the whole dual-mode controller reservation
    // because the BLE library is linked. Give the classic part (~30 KB) back to
    // the heap. Must run before any Bluetooth start; display_radio.cpp brings
    // the controller up in BLE-only mode to match.
    const uint32_t before = ESP.getFreeHeap();
    const esp_err_t rc = esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT);
    Serial.printf("[BOOT] classic BT mem release %s, heap %u -> %u\n", esp_err_to_name(rc),
                  static_cast<unsigned>(before), static_cast<unsigned>(ESP.getFreeHeap()));
  }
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
  indevDriver.scroll_limit = 24;       // px of finger travel before a tap becomes a scroll (default 10)
  indevDriver.long_press_time = 700;   // ms before "hold for details" fires (default 400)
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
  // SUR-60: 12 KiB. [STACK] logs across the Codes/Radio/PIN tests show at most
  // ~3.1 KiB used (min fkloop_free 21444 of 24576), so this keeps ~4x headroom.
  if (xTaskCreatePinnedToCore(fidokeyMainTask, "fkloop", 12288, nullptr, 1,
                              &g_fkloopTask, 1) != pdPASS) {
    Serial.println("[BOOT] fkloop task create failed");
  }
}


void fidokeyMainTask(void *) {
  for (;;) {
  {
    // Longest gap between two passes of this loop = worst-case touch latency.
    static uint32_t lastIter = 0;
    const uint32_t t = millis();
    if (lastIter && (uint32_t)(t - lastIter) > perfLoopGapMax) perfLoopGapMax = t - lastIter;
    lastIter = t;
  }
#ifdef FK_TEST_SIM
  {
    static char sbuf[64];
    static int sn = 0;
    while (Serial.available()) {
      const int c = Serial.read();
      if (c == '\n') {
        sbuf[sn] = 0;
        sn = 0;
        int a, b, c2, d, e;
        if (sscanf(sbuf, "T %d %d %d", &a, &b, &c2) == 3) {
          simX1 = simX2 = a; simY1 = simY2 = b; simDur = c2; simStart = millis(); simActive = true;
          Serial.printf("[SIM] tap %d,%d %dms at %lu\n", a, b, c2, static_cast<unsigned long>(millis()));
        } else if (sscanf(sbuf, "D %d %d %d %d %d", &a, &b, &c2, &d, &e) == 5) {
          simX1 = a; simY1 = b; simX2 = c2; simY2 = d; simDur = e; simStart = millis(); simActive = true;
          Serial.printf("[SIM] drag %d,%d -> %d,%d %dms\n", a, b, c2, d, e);
        } else if (sscanf(sbuf, "P %d", &a) == 1) {
          uiSimPage(a);
        }
      } else if (sn < 63 && c >= 0) {
        sbuf[sn++] = static_cast<char>(c);
      }
    }
  }
#endif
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
      if (displaySleeping) ui.onSleep();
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
#ifdef FK_TEST_SIM
  if (simNoticeAt && (int32_t)(millis() - simNoticeAt) >= 0) {
    simNoticeAt = 0;
    snap.notice = "Code typed";
    snap.noticeErr = false;
  }
#endif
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
#ifdef FK_TEST_SIM
      {
        // Which screen areas get invalidated while idle? (print the first few per second)
        static uint32_t lastInvLog = 0, invCount = 0;
        lv_disp_t *dp = lv_disp_get_default();
        if (dp && dp->inv_p > 0) {
          invCount++;
          if ((uint32_t)(now - lastInvLog) > 700 && invCount > 0) {
            lastInvLog = now;
            for (int i = 0; i < dp->inv_p && i < 3; i++)
              Serial.printf("[INV] %d,%d..%d,%d (n=%u)\n", dp->inv_areas[i].x1, dp->inv_areas[i].y1,
                            dp->inv_areas[i].x2, dp->inv_areas[i].y2, static_cast<unsigned>(invCount));
            invCount = 0;
          }
        }
      }
#endif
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
    // SUR-61: 5 ms (LVGL runs every 5 ms, touch is read every 30 ms). One tick
    // is 1 ms on Arduino, so the loop woke ~1000 times a second for nothing.
    vTaskDelay(pdMS_TO_TICKS(5));
  }
}

void loop() {
  // All work runs on fkloop/fkrx; end the idle Arduino loopTask so its
  // 8 KiB stack goes back to the heap.
  if (g_fkloopTask) vTaskDelete(nullptr);
  vTaskDelay(pdMS_TO_TICKS(1000));
}
