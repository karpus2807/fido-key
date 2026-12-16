#include "fidokey_link.h"

#include <cstdlib>
#include <cstring>
#include <new>

#include <ArduinoJson.h>
#include <driver/uart.h>

#include "hardware.h"
#include "uart_line_reader.h"

namespace {
constexpr uart_port_t kControllerUart = UART_NUM_1;
constexpr int kUartBufferSize = 4096;      // RX ring buffer (fkrx drains it every <=20 ms; was 8 KB)
constexpr int kUartTxBufferSize = 2048;    // TX ring: uart_write_bytes() returns once queued
constexpr int kUartEventQueue = 16;
// Never wait unbounded on the state mutex (only this task and short callers use it).
const TickType_t kMutexWait = pdMS_TO_TICKS(100);
// Receive-path budget per loop() call so LVGL keeps getting CPU time.
constexpr size_t kMaxBytesPerLoop = 1024;
constexpr int kMaxFramesPerLoop = 4;
// A partial line with no new byte for this long is dropped (S3 died mid-frame).
constexpr uint32_t kPartialLineMs = 1000;
constexpr size_t kNoticeMax = 96;
SemaphoreHandle_t stateMutex;
FidokeyState state;
uint32_t s_statusRev;
UartLineReader rxLine;
bool uartReady;
QueueHandle_t uartEvents;
FidokeyLinkStats linkStats;
uint32_t lastRxByteMs;
uint32_t lastRefreshMs;
uint32_t lastTimeoutCheckMs;

// ---- bounded, type-checked field readers for inbound JSON ----
// Every reader returns a safe default on a missing key, wrong type or
// out-of-range value, and never returns a null pointer.
String boundedStr(JsonVariantConst v, size_t maxLen) {
  if (!v.is<const char *>()) return String();
  const char *p = v.as<const char *>();
  if (!p) return String();
  size_t n = 0;
  while (n < maxLen + 4 && p[n]) ++n;  // never scan an unbounded string
  if (n > maxLen) {
    n = maxLen;
    while (n > 0 && (static_cast<uint8_t>(p[n]) & 0xC0) == 0x80) --n;  // keep UTF-8 whole
  }
  String out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    const uint8_t c = static_cast<uint8_t>(p[i]);
    out += (c < 0x20 || c == 0x7F) ? ' ' : static_cast<char>(c);
  }
  return out;
}

int intIn(JsonVariantConst v, int lo, int hi, int def) {
  if (!v.is<int>()) return def;
  const int x = v.as<int>();
  return (x < lo || x > hi) ? def : x;
}

bool boolOf(JsonVariantConst v, bool def) {
  return v.is<bool>() ? v.as<bool>() : def;
}

// Digits only (OTP codes). Anything else is rejected as a whole.
String digitsOnly(JsonVariantConst v, size_t maxLen) {
  if (!v.is<const char *>()) return String();
  const char *p = v.as<const char *>();
  if (!p || !p[0]) return String();
  String out;
  for (size_t i = 0; p[i]; ++i) {
    if (i >= maxLen || p[i] < '0' || p[i] > '9') return String();
    out += p[i];
  }
  return out;
}

// Called with stateMutex held: drop everything the S3 told us. Module state
// goes back to "unknown/offline", TOTP codes and approval prompts disappear.
void markLinkLost(const char *why) {
  const bool keepReset = state.resetComplete;
  // Reset in place: assigning a fresh FidokeyState would put a ~6 KB
  // temporary on the caller's stack (fkrx / fkloop).
  state.~FidokeyState();
  new (&state) FidokeyState();
  state.resetComplete = keepReset;
  state.connection = why;
  state.scanning = true;
  state.linkLost = true;
  s_statusRev++;
}

constexpr char kDisplayRebootLine[] = "RST FIDOKEY/DISP-REBOOT/A3F91C70";
uint32_t readyUntilMs;
uint32_t lastReadyMs;

bool applyResetFrame(const char *line) {
  if (!line || line[0] != 'R' || line[1] != 'S' || line[2] != 'T') return false;
  if (strcmp(line, kDisplayRebootLine) != 0) {
    Serial.println("[LINK] ignoring RST with invalid token");
    return true;
  }
  Serial.println("[LINK] display reboot command accepted");
  delay(30);
  ESP.restart();
  return true;
}

bool applyMsgFrame(const char *line) {
  if (!line || line[0] != 'M' || line[1] != 'S' || line[2] != 'G') return false;
  // "MSGE <text>" = error, "MSGI <text>" = info (explicit flag from the S3);
  // plain "MSG <text>" keeps the old text-based detection as a fallback.
  int explicitKind = -1;
  if ((line[3] == 'E' || line[3] == 'I') && line[4] == ' ') explicitKind = line[3] == 'E' ? 1 : 0;
  const char *text = line + (explicitKind >= 0 ? 4 : 3);
  while (*text == ' ') ++text;
  if (strcmp(text, "Reset complete") == 0) {
    Serial.println("[LINK] Reset complete");
    if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
      state.resetComplete = true;
      s_statusRev++;
      xSemaphoreGive(stateMutex);
    }
    return true;
  }
  if (text[0] && stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    // Overlong text is truncated on a UTF-8 boundary, control bytes blanked.
    size_t n = 0;
    while (n < kNoticeMax + 4 && text[n]) ++n;
    if (n > kNoticeMax) {
      n = kNoticeMax;
      while (n > 0 && (static_cast<uint8_t>(text[n]) & 0xC0) == 0x80) --n;
    }
    String clean;
    clean.reserve(n);
    for (size_t i = 0; i < n; ++i) {
      const uint8_t c = static_cast<uint8_t>(text[i]);
      clean += (c < 0x20 || c == 0x7F) ? ' ' : static_cast<char>(c);
    }
    state.notice = clean;
    state.noticeErr = explicitKind >= 0
                          ? explicitKind == 1
                          : (strstr(text, "fail") || strstr(text, "Could") ||
                             strstr(text, "unplug") || strstr(text, "not") ||
                             strstr(text, "Set time") || strstr(text, "busy"));
    s_statusRev++;
    xSemaphoreGive(stateMutex);
  }
  return true;
}

bool applyCountdownFrame(const char *line) {
  if (!line || line[0] != 'C' || line[1] != 'D' || line[2] != ' ') return false;
  char *end = nullptr;
  const long n = strtol(line + 3, &end, 10);
  if (end == line + 3 || *end != '\0' || n < -1 || n > 10) return false;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    if (state.resetCountdown != n) Serial.printf("[LINK] reset countdown %ld\n", n);
    if (state.resetCountdown != static_cast<int>(n)) s_statusRev++;
    state.resetCountdown = static_cast<int>(n);
    state.lastCdMs = millis();
    xSemaphoreGive(stateMutex);
  }
  return true;
}

bool applyOtaFrame(const char *line) {
  // S3 firmware update progress: "OTA n" (0..100 percent, 101 restarting, -1 failed).
  if (!line || line[0] != 'O' || line[1] != 'T' || line[2] != 'A' || line[3] != ' ') return false;
  char *end = nullptr;
  const long n = strtol(line + 4, &end, 10);
  if (end == line + 4 || *end != '\0' || n < -1 || n > 101) return false;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    state.otaState = n < 0 ? -2 : static_cast<int>(n);
    const uint32_t t = millis();
    state.otaMs = t ? t : 1;
    state.otaSeq++;
    s_statusRev++;
    xSemaphoreGive(stateMutex);
  }
  return true;
}

bool applyLedFrame(const char *line) {
  // Compact S3 frame: "LED r g b". Stack parse only, no heap.
  if (!line || line[0] != 'L' || line[1] != 'E' || line[2] != 'D') return false;
  const char *p = line + 3;
  while (*p == ' ') ++p;
  char *end = nullptr;
  const long r = strtol(p, &end, 10);
  if (end == p) return false;
  p = end;
  while (*p == ' ') ++p;
  const long g = strtol(p, &end, 10);
  if (end == p) return false;
  p = end;
  while (*p == ' ') ++p;
  const long b = strtol(p, &end, 10);
  if (end == p) return false;
  const uint8_t rr = static_cast<uint8_t>(constrain(r, 0, 255));
  const uint8_t gg = static_cast<uint8_t>(constrain(g, 0, 255));
  const uint8_t bb = static_cast<uint8_t>(constrain(b, 0, 255));
  static uint8_t lastR = 0xFF, lastG = 0xFF, lastB = 0xFF;
  if (rr != lastR || gg != lastG || bb != lastB) {
    Serial.printf("[LED] rx %u %u %u\n", rr, gg, bb);
    lastR = rr;
    lastG = gg;
    lastB = bb;
  }
  setRgbLed(rr, gg, bb);
  return true;
}


bool writeCommand(const JsonDocument &document) {
  if (!uartReady) return false;
  char output[1024];
  const size_t length = serializeJson(document, output, sizeof(output) - 1);
  if (length == 0 || length != measureJson(document)) {
    Serial.println("[LINK] Command too large");
    memset(output, 0, sizeof(output));
    linkStats.txFailures++;
    return false;
  }
  output[length] = '\n';
  const int written = uart_write_bytes(kControllerUart, output, length + 1);
  memset(output, 0, sizeof(output));
  if (written != static_cast<int>(length + 1)) {
    Serial.println("[LINK] Command write failed");
    linkStats.txFailures++;
    return false;
  }
  return true;
}

// Drain driver events without blocking. Overruns and framing errors mean the
// byte stream is damaged: flush what is buffered and resync on the next newline.
void serviceUartEvents() {
  if (!uartEvents) return;
  uart_event_t event;
  for (int i = 0; i < 32 && xQueueReceive(uartEvents, &event, 0) == pdTRUE; ++i) {
    switch (event.type) {
      case UART_FIFO_OVF:
      case UART_BUFFER_FULL:
        linkStats.overruns++;
        uart_flush_input(kControllerUart);
        xQueueReset(uartEvents);
        rxLine.poison();
        Serial.println("[LINK] RX overrun, flushed and resyncing");
        return;
      case UART_FRAME_ERR:
      case UART_PARITY_ERR:
      case UART_BREAK:
        linkStats.framingErrors++;
        rxLine.poison();
        break;
      default:
        break;
    }
  }
}

void noteDiscard() {
  linkStats.framesDropped++;
  switch (rxLine.lastReason()) {
    case UartLineReader::Reason::Oversize: linkStats.oversize++; break;
    case UartLineReader::Reason::Garbage:
    case UartLineReader::Reason::BadStart: linkStats.garbage++; break;
    default: break;
  }
  // Throttled: a noisy/unplugged line must not flood the serial console.
  static uint32_t lastLogMs;
  const uint32_t now = millis();
  if (now - lastLogMs > 2000) {
    lastLogMs = now;
    Serial.printf("[LINK] dropped frames=%u (oversize=%u garbage=%u parse=%u overrun=%u framing=%u)\n",
                  static_cast<unsigned>(linkStats.framesDropped),
                  static_cast<unsigned>(linkStats.oversize),
                  static_cast<unsigned>(linkStats.garbage),
                  static_cast<unsigned>(linkStats.parseErrors),
                  static_cast<unsigned>(linkStats.overruns),
                  static_cast<unsigned>(linkStats.framingErrors));
  }
}
}  // namespace

void rxTaskMain(void *arg);
TaskHandle_t g_fkrxTask = nullptr;
extern volatile bool s_rxTaskRunning;

bool FidokeyLink::begin() {
  stateMutex = xSemaphoreCreateMutex();
  if (!stateMutex) {
    Serial.println("[LINK] State mutex allocation failed");
    return false;
  }
  state.connection = "Waiting for UART controller";
  state.scanning = true;

  uart_config_t config = {};
  config.baud_rate = 115200;
  config.data_bits = UART_DATA_8_BITS;
  config.parity = UART_PARITY_DISABLE;
  config.stop_bits = UART_STOP_BITS_1;
  config.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
  esp_err_t error = uart_param_config(kControllerUart, &config);
  if (error == ESP_OK)
    error = uart_set_pin(kControllerUart, 22, 21, UART_PIN_NO_CHANGE,
                         UART_PIN_NO_CHANGE);
  if (error == ESP_OK)
    error = uart_driver_install(kControllerUart, kUartBufferSize, kUartTxBufferSize,
                                kUartEventQueue, &uartEvents, 0);
  if (error != ESP_OK) {
    Serial.printf("[LINK] UART init failed: %s\n", esp_err_to_name(error));
    uartEvents = nullptr;
    return false;
  }
  uartReady = true;
  // Dedicated reader above the UI task (prio 1) on the same core.
  // handleJson has an ~11.6 KB stack frame (std::array<FidokeyAccount,30> prior
  // + FidokeyState temporaries), so 10 KiB overflowed. 18 KiB leaves margin.
  // 12 KiB: measured peak use ~4.2 KiB with a full 22-account frame (SUR-56).
  // 8 KiB (SUR-60): ~1.9x the measured peak; headroom is logged every 10 s.
  if (xTaskCreatePinnedToCore(rxTaskMain, "fkrx", 8192, this, 2, &g_fkrxTask, 1) == pdPASS)
    s_rxTaskRunning = true;
  else
    Serial.println("[LINK] RX task create failed; polling from loop()");
  return true;
}

// Bytes read from the driver but not yet pushed (the frame cap can stop mid-chunk).
uint8_t s_rxCarry[64];
int s_rxCarryLen;
int s_rxCarryPos;
volatile bool s_rxTaskRunning;
volatile bool s_rxResetRequested;

void rxTaskMain(void *arg) {
  FidokeyLink *self = static_cast<FidokeyLink *>(arg);
  for (;;) {
    // Blocks up to 20 ms for data, so a long LVGL render on the other task
    // can no longer let the RX ring overflow.
    self->pumpRx(4096, 8, pdMS_TO_TICKS(20));
  }
}

void FidokeyLink::pumpRx(size_t maxBytes, int maxFrames, uint32_t waitTicks) {
  if (!uartReady) {
    if (waitTicks) vTaskDelay(waitTicks);
    return;
  }
  if (s_rxResetRequested) {
    s_rxResetRequested = false;
    rxLine.reset();
    s_rxCarryLen = s_rxCarryPos = 0;
  }
  serviceUartEvents();
  size_t budget = maxBytes;
  int frames = 0;
  bool firstRead = true;
  // The frame cap is checked per byte; unread bytes stay in s_rxCarry.
  while (frames < maxFrames) {
    if (s_rxCarryPos >= s_rxCarryLen) {
      if (budget == 0) break;
      const int want = static_cast<int>(budget < sizeof(s_rxCarry) ? budget : sizeof(s_rxCarry));
      const int count = uart_read_bytes(kControllerUart, s_rxCarry, want,
                                        firstRead ? static_cast<TickType_t>(waitTicks) : 0);
      firstRead = false;
      if (count <= 0) break;
      s_rxCarryLen = count;
      s_rxCarryPos = 0;
      budget -= static_cast<size_t>(count);
      const uint32_t t = millis();
      lastRxByteMs = t ? t : 1;
    }
    while (s_rxCarryPos < s_rxCarryLen && frames < maxFrames) {
      const UartLineReader::Result result =
          rxLine.push(static_cast<char>(s_rxCarry[s_rxCarryPos++]));
      if (result == UartLineReader::Result::Frame) {
        frames++;
        const char *line = rxLine.line();
        bool ok;
        switch (line[0]) {
          case 'L': ok = applyLedFrame(line); break;
          case 'R': ok = applyResetFrame(line); break;
          case 'M': ok = applyMsgFrame(line); break;
          case 'C': ok = applyCountdownFrame(line); break;
          case 'O': ok = applyOtaFrame(line); break;
          default: ok = handleJson(line); break;
        }
        if (ok) linkStats.framesOk++;
        else {
          linkStats.framesDropped++;
          linkStats.parseErrors++;
        }
      } else if (result == UartLineReader::Result::Discarded) {
        noteDiscard();
      }
    }
  }
  // The S3 stopped in the middle of a line: forget the fragment so the next
  // complete frame is not glued onto it.
  if (rxLine.hasPartial() && lastRxByteMs && (uint32_t)(millis() - lastRxByteMs) > kPartialLineMs) {
    rxLine.reset();
    linkStats.framesDropped++;
    linkStats.garbage++;
  }
}

void FidokeyLink::loop() {
  const uint32_t now = millis();
  if (uartReady && !s_rxTaskRunning) pumpRx(kMaxBytesPerLoop, kMaxFramesPerLoop, 0);

  // Link-dead detection and stale-state cleanup (checked at most every 50 ms).
  if (stateMutex && (uint32_t)(now - lastTimeoutCheckMs) >= 50) {
    lastTimeoutCheckMs = now;
    bool needRefresh = false;
    if (xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
      // Fresh reading: frames handled earlier in this loop stamp lastStatusMs
      // after `now` was taken, and (now - lastStatusMs) would underflow.
      const uint32_t checkNow = millis();
      if (state.connected && (uint32_t)(checkNow - state.lastStatusMs) > kLinkTimeoutMs) {
        markLinkLost("UART controller timeout");
        linkStats.linkTimeouts++;
        Serial.println("[LINK] Controller timed out (no status frame), UI set offline");
      } else if (state.resetCountdown >= 0 &&
                 (uint32_t)(checkNow - state.lastCdMs) > kCountdownStaleMs) {
        state.resetCountdown = -1;
        s_statusRev++;
      }
      // After a reconnect the S3 only sends accounts when they change; ask for
      // a full status when the list is missing.
      if (state.connected && state.otpCount > 0 && state.accounts[0].idx < 0 &&
          (uint32_t)(now - lastRefreshMs) > 2000)
        needRefresh = true;
      xSemaphoreGive(stateMutex);
    }
    if (needRefresh) {
      lastRefreshMs = now;
      refresh();
    }
  }

  if (readyUntilMs && (int32_t)(readyUntilMs - now) > 0 &&
      (lastReadyMs == 0 || (uint32_t)(now - lastReadyMs) >= 500)) {
    lastReadyMs = now;
    JsonDocument document;
    document["cmd"] = "ready";
    if (writeCommand(document)) Serial.println("[LINK] ready sent");
  }
}

void FidokeyLink::reconnect() {
  if (s_rxTaskRunning) s_rxResetRequested = true;  // the RX task owns rxLine
  else rxLine.reset();
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    markLinkLost("Waiting for UART controller");
    state.linkLost = false;
    xSemaphoreGive(stateMutex);
  }
}

bool FidokeyLink::approve() {
  return sendCommand("approve");
}

bool FidokeyLink::reject() {
  return sendCommand("reject");
}

bool FidokeyLink::sendCommand(const char *command) {
  // Only three fields are needed; copying the whole FidokeyState here put
  // ~6 KB on the UI task stack inside an LVGL event callback.
  struct { bool connected = false, pending = false; uint32_t nonce = 0; } current;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    current.connected = state.connected;
    current.pending = state.pending;
    current.nonce = state.nonce;
    xSemaphoreGive(stateMutex);
  }
  /* Nonce is a raw uint32 from the S3 (esp_random). Do not use String::toInt()
   * or atol: those are signed 32-bit on the ESP32 and overflow for values
   * above 2147483647, so about half of approvals would be sent with a
   * corrupted nonce and ignored as stale by the S3. */
  if (!current.connected || !current.pending || current.nonce == 0) {
    Serial.printf("[FIDO] %s blocked (connected=%d pending=%d nonce=%lu)\n",
                  command ? command : "?", current.connected ? 1 : 0,
                  current.pending ? 1 : 0, (unsigned long)current.nonce);
    return false;
  }
  JsonDocument document;
  document["cmd"] = command;
  document["nonce"] = current.nonce;
  const bool ok = writeCommand(document);
  Serial.printf("[FIDO] tx {\"cmd\":\"%s\",\"nonce\":%lu} %s\n",
                command, (unsigned long)current.nonce, ok ? "ok" : "failed");
  return ok;
}

bool FidokeyLink::handleJson(const char *json) {
  // No PSRAM: keep only the keys this parser reads (drops e.g. uptime,
  // display_link) and refuse a frame when the heap clearly cannot hold it.
  static JsonDocument filter;
  if (filter.isNull()) {
    static const char *const kKeys[] = {
        "fw", "usb", "wifi", "ble", "ble_enabled", "ble_adv", "ble_scan", "ble_count",
        "pin_set", "pin_custom", "notice", "notice_err", "notice_id", "rtc", "rtc_ok",
        "sntp", "nfc", "otp_count", "pin_retries", "type_enter", "atecc", "time", "bat",
        "net", "networks", "saved_wifi", "ble_devices", "ble_bonds", "ble_peers",
        "ble_pair", "request", "accounts", "locked", "unlock_wait"};
    for (const char *key : kKeys) filter[key] = true;
  }
  const size_t jsonLen = strlen(json);
  const uint32_t freeHeap = ESP.getFreeHeap();
  static uint32_t minFreeSeen = UINT32_MAX;
  if (freeHeap < minFreeSeen) minFreeSeen = freeHeap;
  if (freeHeap < jsonLen + 6144) {
    static uint32_t lastHeapLogMs;
    if ((uint32_t)(millis() - lastHeapLogMs) > 2000) {
      lastHeapLogMs = millis();
      Serial.printf("[LINK] low heap %u B for %u B frame (min %u); dropped\n",
                    static_cast<unsigned>(freeHeap), static_cast<unsigned>(jsonLen),
                    static_cast<unsigned>(minFreeSeen));
    }
    return false;
  }
  JsonDocument document;
  const DeserializationError error =
      deserializeJson(document, json, DeserializationOption::Filter(filter),
                      DeserializationOption::NestingLimit(8));
  if (error || document.overflowed()) {
    Serial.printf("[UART JSON ERROR] %s\n", error ? error.c_str() : "out of memory");
    return false;
  }
  if (!document.is<JsonObject>() || !document["fw"].is<const char *>() ||
      !document["usb"].is<bool>()) {
    Serial.println("[LINK] Invalid status frame");
    return false;
  }

  // Everything that goes stale is rebuilt from scratch on every frame, so a
  // field the S3 stops reporting (or never reports) falls back to its
  // "unknown / not present" default instead of keeping the last value. Only
  // the account list (sent on change), a few settings and the non-JSON frame
  // state are carried over.
  static FidokeyState next;
  // Reset in place: `next = FidokeyState()` builds a 4 KB temporary on the stack.
  next.~FidokeyState();
  new (&next) FidokeyState();
  bool wasConnected = false;
  if (!stateMutex || xSemaphoreTake(stateMutex, kMutexWait) != pdTRUE) return false;
  wasConnected = state.connected;
  next.accounts = state.accounts;
  next.otpCount = state.otpCount;
  next.typeEnter = state.typeEnter;
  next.pinRetries = state.pinRetries;
  xSemaphoreGive(stateMutex);

  const uint32_t now = millis();
  next.connected = true;
  next.scanning = false;
  next.linkLost = false;
  next.usb = boolOf(document["usb"], false);
  next.wifi = boolOf(document["wifi"], false);
  next.ble = boolOf(document["ble"], false);
  next.bleReported = !document["ble_enabled"].isNull();
  next.bleEnabled = boolOf(document["ble_enabled"], false);
  next.bleAdv = boolOf(document["ble_adv"], false);
  next.bleScanning = boolOf(document["ble_scan"], false);
  next.bleCount = intIn(document["ble_count"], 0, 8, 0);
  next.pinSet = boolOf(document["pin_set"], false);
  next.pinCustom = boolOf(document["pin_custom"], false);
  next.locked = boolOf(document["locked"], false);
  next.unlockWait = boolOf(document["unlock_wait"], false);
  next.notice = boundedStr(document["notice"], kNoticeMax);
  next.noticeErr = boolOf(document["notice_err"], false);
  {
    // The S3 resends the same cached frame; toast a given notice id only once.
    static uint32_t lastNoticeId;
    if (!wasConnected) lastNoticeId = 0;  // S3 may have rebooted (ids restart)
    if (document["notice_id"].is<uint32_t>()) {
      const uint32_t id = document["notice_id"].as<uint32_t>();
      if (id != 0 && id == lastNoticeId) next.notice = String();
      else if (id != 0) lastNoticeId = id;
    }
  }
  next.rtcReported = !document["rtc"].isNull();
  next.rtc = boolOf(document["rtc"], false);
  next.rtcGood = next.rtc && boolOf(document["rtc_ok"], false);
  next.sntpReported = !document["sntp"].isNull();
  next.sntp = boolOf(document["sntp"], false);
  next.nfc = boolOf(document["nfc"], false);
  next.otpCount = intIn(document["otp_count"], 0, 99, next.otpCount);
  next.pinRetries = intIn(document["pin_retries"], -1, 32, next.pinRetries);
  next.typeEnter = boolOf(document["type_enter"], next.typeEnter);
  next.firmwareVersion = boundedStr(document["fw"], 16);
  if (next.firmwareVersion.isEmpty()) next.firmwareVersion = "0.7";

  // Secure element (ATECC608B): optional. Accepts a bool or an object.
  {
    JsonVariantConst se = document["atecc"];
    if (se.is<bool>()) {
      next.ateccReported = true;
      next.ateccPresent = se.as<bool>();
    } else if (se.is<JsonObjectConst>()) {
      next.ateccReported = true;
      next.ateccPresent = boolOf(se["present"], boolOf(se["ok"], false));
      next.ateccLocked = boolOf(se["locked"], false);
    }
  }

  // Time first: OTP expiry needs it.
  const int64_t unixTime = document["time"].is<int64_t>() ? document["time"].as<int64_t>() : 0LL;
  if (unixTime > 1700000000LL && unixTime < 4000000000LL) {
    const uint32_t minuteOfDay =
        (static_cast<uint32_t>(unixTime + 19800LL) / 60u) % 1440u;
    char formatted[12];
    snprintf(formatted, sizeof(formatted), "%02u:%02u",
             static_cast<unsigned>(minuteOfDay / 60u), static_cast<unsigned>(minuteOfDay % 60u));
    next.time = formatted;
    next.unixTime = unixTime;
  }

  {
    JsonVariantConst battery = document["bat"];
    if (battery.is<JsonObjectConst>()) {
      next.batReported = true;
      next.batteryPercent = intIn(battery["pct"], 0, 100, -1);
      next.batteryVoltage = intIn(battery["mv"], 0, 6000, 0) / 1000.0f;
      const String batteryState = boundedStr(battery["state"], 8);
      next.charging = batteryState == "chg" || batteryState == "full";
      next.batteryGauge = boolOf(battery["gauge"], false);
      next.batteryPresent = boolOf(battery["present"], next.batteryPercent >= 0);
    }
  }

  {
    JsonVariantConst network = document["net"];
    if (network.is<JsonObjectConst>()) {
      next.netReported = true;
      next.ap = boolOf(network["ap"], false);
      next.station = boolOf(network["sta"], false);
      next.staOn = boolOf(network["sta_on"], false);
      next.staEnabled = boolOf(network["sta_en"], true);
      next.apClients = intIn(network["ap_clients"], 0, 32, 0);
      next.rssi = intIn(network["rssi"], -127, 20, 0);
      next.ip = boundedStr(network["ip"], 45);
      next.staSsid = boundedStr(network["sta_ssid"], 32);
      next.staIp = boundedStr(network["sta_ip"], 45);
      if (next.staIp.isEmpty()) next.staIp = next.ip;
      next.staGateway = boundedStr(network["sta_gw"], 45);
      next.apSsid = boundedStr(network["ap_ssid"], 32);
      next.apIp = boundedStr(network["ap_ip"], 45);
    }
  }

  next.networks = {};
  next.networkCount = 0;
  {
    JsonVariantConst list = document["networks"];
    if (list.is<JsonArrayConst>()) {
      for (JsonVariantConst item : list.as<JsonArrayConst>()) {
        if (next.networkCount >= static_cast<int>(next.networks.size())) break;
        if (!item.is<JsonObjectConst>()) continue;
        const String ssid = boundedStr(item["ssid"], 32);
        if (ssid.isEmpty()) continue;
        FidokeyNetwork &out = next.networks[next.networkCount];
        out.ssid = ssid;
        out.rssi = intIn(item["rssi"], -127, 0, 0);
        out.secure = boolOf(item["secure"], false);
        out.authmode = static_cast<uint8_t>(intIn(item["auth"], 0, 255, 0));
        out.enterprise = boolOf(item["enterprise"], false);
        next.networkCount++;
      }
    }
  }

  next.savedWifi = {};
  next.savedWifiCount = 0;
  {
    JsonVariantConst list = document["saved_wifi"];
    if (list.is<JsonArrayConst>()) {
      for (JsonVariantConst item : list.as<JsonArrayConst>()) {
        if (next.savedWifiCount >= static_cast<int>(next.savedWifi.size())) break;
        if (!item.is<JsonObjectConst>()) continue;
        const String ssid = boundedStr(item["ssid"], 32);
        if (ssid.isEmpty()) continue;
        FidokeyNetwork &out = next.savedWifi[next.savedWifiCount];
        out.ssid = ssid;
        out.authmode = static_cast<uint8_t>(intIn(item["auth"], 0, 255, 0));
        out.enterprise = boolOf(item["enterprise"], false);
        out.connected = boolOf(item["connected"], false);
        next.savedWifiCount++;
      }
    }
  }

  auto readBle = [](JsonVariantConst list, BleDevice *out, size_t cap, int &count,
                    bool withRssi, bool withConnected) {
    count = 0;
    if (!list.is<JsonArrayConst>()) return;
    for (JsonVariantConst item : list.as<JsonArrayConst>()) {
      if (static_cast<size_t>(count) >= cap) break;
      if (!item.is<JsonObjectConst>()) continue;
      const String addr = boundedStr(item["addr"], 17);
      if (addr.isEmpty()) continue;
      BleDevice &dev = out[count];
      dev.addr = addr;
      dev.name = boundedStr(item["name"], 32);
      dev.rssi = withRssi ? intIn(item["rssi"], -127, 20, 0) : 0;
      dev.connected = withConnected ? boolOf(item["connected"], false) : false;
      count++;
    }
  };
  next.bleDevices = {};
  next.bleBonds = {};
  next.blePeers = {};
  readBle(document["ble_devices"], next.bleDevices.data(), next.bleDevices.size(),
          next.bleDeviceCount, true, false);
  readBle(document["ble_bonds"], next.bleBonds.data(), next.bleBonds.size(),
          next.bleBondCount, false, true);
  readBle(document["ble_peers"], next.blePeers.data(), next.blePeers.size(),
          next.blePeerCount, false, false);

  {
    JsonVariantConst blePair = document["ble_pair"];
    if (blePair.is<JsonObjectConst>()) {
      const String mode = boundedStr(blePair["mode"], 8);
      const bool known = mode == "confirm" || mode == "display" || mode == "entry";
      // An unknown mode would leave the pairing overlay with no buttons: ignore it.
      next.blePairPending = known && boolOf(blePair["pending"], false);
      if (next.blePairPending) {
        next.blePairMode = mode;
        next.blePairAddr = boundedStr(blePair["addr"], 17);
        next.blePairName = boundedStr(blePair["name"], 32);
        next.blePairPasskey = static_cast<uint32_t>(intIn(blePair["passkey"], 0, 999999, 0));
      }
    }
  }

  {
    JsonVariantConst request = document["request"];
    if (request.is<JsonObjectConst>()) {
      const int operation = intIn(request["op"], 0, 255, 0);
      const uint32_t nonce =
          request["nonce"].is<uint32_t>() ? request["nonce"].as<uint32_t>() : 0u;
      // No nonce means the approval could never be answered: do not prompt.
      next.pending = boolOf(request["pending"], false) && nonce != 0;
      next.nonce = next.pending ? nonce : 0;
      if (next.pending)
        next.pendingText = operation == 1 ? "Approve credential registration"
                           : operation == 2 ? "Approve authentication request"
                                            : "Confirm controller request";
    }
  }

  if (document["accounts"].is<JsonArray>()) {
    // Only the last known codes are needed to carry over (frames that omit
    // "otp"): a compact cache instead of a third full account array.
    // Only the RX task parses frames, so no sharing.
    struct PriorCode { int16_t idx; bool hotp; FixedStr<12> otp; int64_t expire; };
    static PriorCode prior[kFidokeyMaxAccounts];
    static int priorCount;
    priorCount = 0;
    for (const auto &old : next.accounts) {
      if (old.idx < 0 || old.otp.isEmpty() || priorCount >= kFidokeyMaxAccounts) continue;
      PriorCode &pc = prior[priorCount++];
      pc.idx = old.idx;
      pc.hotp = old.kind == "hotp";
      pc.otp = old.otp.c_str();
      pc.expire = old.otpExpireUnix;
    }
    // SUR-65 paging: a frame with "acc_off" carries one page of a longer list.
    // Offset 0 (or no "acc_off", the old single-frame format) starts a new
    // list; later pages are written after it without clearing.
    const bool paged = document["acc_off"].is<int>();
    const int pageOff = paged ? intIn(document["acc_off"], 0, kFidokeyMaxAccounts, 0) : 0;
    const int pageTot = paged ? intIn(document["acc_tot"], 0, kFidokeyMaxAccounts, 0) : 0;
    if (pageOff == 0) {
      for (auto &slot : next.accounts) slot = FidokeyAccount();
    }
    int accountIndex = pageOff;
    for (JsonVariantConst item : document["accounts"].as<JsonArrayConst>()) {
      if (accountIndex >= static_cast<int>(next.accounts.size())) break;
      if (!item.is<JsonObjectConst>()) continue;
      FidokeyAccount &acc = next.accounts[accountIndex];
      acc.issuer = boundedStr(item["iss"], 39);
      acc.account = boundedStr(item["acc"], 47);
      if (acc.issuer.isEmpty() && acc.account.isEmpty())
        acc.account = boundedStr(item["name"], 47);
      const String kind = boundedStr(item["kind"], 8);
      acc.kind = kind == "hotp" ? "hotp" : "totp";
      const String algo = boundedStr(item["alg"], 8);
      acc.algo = (algo == "SHA256" || algo == "SHA512") ? algo : String("SHA1");
      acc.digits = intIn(item["dig"], 4, 10, 6);
      acc.period = intIn(item["per"], 1, 300, 30);
      if (acc.kind == "hotp" && item["per"].is<int>() && item["per"].as<int>() == 0) acc.period = 0;
      acc.idx = intIn(item["idx"], 0, 255, accountIndex);
      const bool hotp = acc.kind == "hotp";
      const String otp = digitsOnly(item["otp"], 10);
      if (!otp.isEmpty() && (hotp || next.unixTime > 0)) {
        acc.otp = otp;
        acc.otpExpireUnix =
            hotp ? 0 : (next.unixTime / acc.period + 1) * static_cast<int64_t>(acc.period);
      } else if (item["otp"].isNull() && !item["otp"].isUnbound()) {
        /* S3 explicitly sent otp:null (no valid code): drop any stale code. */
        acc.otp = "";
        acc.otpExpireUnix = 0;
      } else {
        for (int p = 0; p < priorCount; ++p) {
          if (prior[p].idx == acc.idx && prior[p].hotp == hotp) {
            acc.otp = prior[p].otp.c_str();
            acc.otpExpireUnix = prior[p].expire;
            break;
          }
        }
      }
      accountIndex++;
    }
    if (paged && pageTot > 0) {
      // Drop rows past the reported total (an account was deleted).
      for (int k = pageTot; k < static_cast<int>(next.accounts.size()); ++k)
        next.accounts[k] = FidokeyAccount();
    }
    if (accountIndex > next.otpCount) next.otpCount = accountIndex;
  }

  next.connection = "UART controller ready";
  next.controllerName = "Fidokey S3";
  next.lastStatusMs = now ? now : 1;
  if (xSemaphoreTake(stateMutex, kMutexWait) != pdTRUE) return false;
  // Frames that are not JSON own these fields; keep them.
  next.resetComplete = state.resetComplete;
  next.resetCountdown = state.resetCountdown;
  next.lastCdMs = state.lastCdMs;
  state = std::move(next);  // next is rebuilt from scratch on the next frame
  s_statusRev++;
  xSemaphoreGive(stateMutex);
  if (!wasConnected) {
    Serial.println("[LINK] Controller online");
    lastRefreshMs = now;
    refresh();   // ask for a complete frame (accounts are otherwise only sent on change)
  }
  return true;
}

bool FidokeyLink::command(const char *name, bool enabled) {
  if (!connected()) return false;
  JsonDocument document;
  document["cmd"] = name;
  document["enable"] = enabled;
  return writeCommand(document);
}

bool FidokeyLink::refresh() {
  return command("refresh", true);
}

bool FidokeyLink::setWifi(bool enabled) {
  return command("wifi", enabled);
}

bool FidokeyLink::setSta(bool enabled) {
  return command("sta_enable", enabled);
}

bool FidokeyLink::setApPassword(const String &password) {
  if (!connected() || password.length() < 8 || password.length() > 64) {
    Serial.println("[LINK] SoftAP password rejected (length)");
    return false;
  }
  JsonDocument document;
  document["cmd"] = "ap_pass";
  document["password"] = password;
  const bool ok = writeCommand(document);
  Serial.printf("[LINK] SoftAP password command %s\n", ok ? "sent" : "failed");
  return ok;
}

bool FidokeyLink::setBle(bool enabled) {
  return command("ble", enabled);
}

bool FidokeyLink::scanWifi() {
  return command("wifi_scan", true);
}

bool FidokeyLink::scanBle() {
  return command("ble_scan", true);
}

bool FidokeyLink::connectBle(const String &addr) {
  if (!connected() || addr.length() < 11 || addr.length() > 17) return false;
  JsonDocument document;
  document["cmd"] = "ble_connect";
  document["addr"] = addr;
  return writeCommand(document);
}

bool FidokeyLink::disconnectBle(const String &addr) {
  if (!connected()) return false;
  JsonDocument document;
  document["cmd"] = "ble_disconnect";
  if (addr.length()) document["addr"] = addr;
  return writeCommand(document);
}

bool FidokeyLink::forgetBle(const String &addr) {
  if (!connected() || addr.length() < 11 || addr.length() > 17) return false;
  JsonDocument document;
  document["cmd"] = "ble_forget";
  document["addr"] = addr;
  return writeCommand(document);
}

bool FidokeyLink::forgetWifi(const String &ssid) {
  if (!connected() || ssid.isEmpty() || ssid.length() > 32) return false;
  JsonDocument document;
  document["cmd"] = "wifi_forget";
  document["ssid"] = ssid;
  return writeCommand(document);
}

bool FidokeyLink::blePair(bool accept) {
  if (!connected()) return false;
  JsonDocument document;
  document["cmd"] = "ble_pair";
  document["enable"] = accept;
  return writeCommand(document);
}

bool FidokeyLink::blePasskey(uint32_t passkey) {
  if (!connected() || passkey > 999999) return false;
  JsonDocument document;
  document["cmd"] = "ble_passkey";
  document["passkey"] = passkey;
  return writeCommand(document);
}

bool FidokeyLink::disconnectWifi() {
  return command("wifi_disconnect", true);
}

bool FidokeyLink::connectWifi(const String &ssid, const String &password) {
  WifiJoin join;
  join.ssid = ssid;
  join.password = password;
  return connectWifi(join);
}

bool FidokeyLink::connectWifi(const WifiJoin &join) {
  if (!connected() || join.ssid.isEmpty() || join.ssid.length() > 32 ||
      join.password.length() > 64 || join.identity.length() > 64 ||
      join.username.length() > 64 || join.anonymous.length() > 64) {
    Serial.println("[LINK] Invalid Wi-Fi connection request");
    return false;
  }
  JsonDocument document;
  document["cmd"] = "wifi_connect";
  document["ssid"] = join.ssid;
  document["password"] = join.password;
  document["identity"] = join.identity;
  document["username"] = join.username;
  document["anonymous"] = join.anonymous;
  document["eap"] = join.eap == 1 ? "ttls" : "peap";
  document["phase2"] = join.phase2 == 1 ? "pap" : "mschapv2";
  document["enterprise"] = join.enterprise;
  document["hidden"] = join.hidden;
  document["validate"] = join.validate;
  if (join.authmode != 0xFF) document["auth"] = join.authmode;
  return writeCommand(document);
}

bool FidokeyLink::addTotp(const String &name, const String &secret, const String &kind,
                          int digits, int period, uint64_t counter,
                          const String &issuer, const String &account) {
  if (!connected() || secret.isEmpty() || secret.length() >= 89) {
    Serial.println("[LINK] Invalid OTP account");
    return false;
  }
  if (name.isEmpty() && issuer.isEmpty() && account.isEmpty()) {
    Serial.println("[LINK] Invalid OTP account");
    return false;
  }
  if (name.length() >= 48 || issuer.length() >= 40 || account.length() >= 48) {
    Serial.println("[LINK] OTP name too long");
    return false;
  }
  JsonDocument document;
  document["cmd"] = "totp_add";
  document["name"] = name.length() ? name : (account.length() ? account : issuer);
  document["secret"] = secret;
  document["kind"] = kind;
  document["digits"] = digits;
  document["period"] = period;
  document["counter"] = counter;
  if (issuer.length()) document["issuer"] = issuer;
  if (account.length()) document["account"] = account;
  return writeCommand(document);
}

bool FidokeyLink::typeOtp(int index) {
  if (!connected() || index < 0) return false;
  JsonDocument document;
  document["cmd"] = "otp_type";
  document["index"] = index;
  return writeCommand(document);
}

bool FidokeyLink::setTypeEnter(bool enabled) {
  if (!connected()) return false;
  JsonDocument document;
  document["cmd"] = "type_enter";
  document["enable"] = enabled;
  return writeCommand(document);
}

bool FidokeyLink::deleteTotp(int index) {
  if (!connected() || index < 0) return false;
  JsonDocument document;
  document["cmd"] = "totp_del";
  document["index"] = index;
  return writeCommand(document);
}

bool FidokeyLink::sendReady() {
  readyUntilMs = millis() + 10000;
  lastReadyMs = 0;
  JsonDocument document;
  document["cmd"] = "ready";
  return writeCommand(document);
}

bool FidokeyLink::takeResetComplete() {
  bool value = false;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    value = state.resetComplete;
    state.resetComplete = false;
    xSemaphoreGive(stateMutex);
  }
  return value;
}

bool FidokeyLink::setPin(const String &newPin) {
  if (!connected() || newPin.length() < 12 || newPin.length() > 63) {
    Serial.println("[LINK] PIN set rejected (length)");
    return false;
  }
  JsonDocument document;
  document["cmd"] = "pin_set";
  document["new"] = newPin;
  return writeCommand(document);
}

bool FidokeyLink::unlock(const char *pin) {
  const size_t n = pin ? strnlen(pin, 64) : 0;
  if (!connected() || n == 0 || n > 63) {
    Serial.println("[LINK] unlock rejected (length)");
    return false;
  }
  if (!uartReady) return false;
  // Manual JSON: 23 bytes of framing + up to 63*6 escaped bytes.
  char frame[24 + 63 * 6 + 4];
  size_t o = 0;
  static const char kHead[] = "{\"cmd\":\"unlock\",\"pin\":\"";
  memcpy(frame, kHead, sizeof(kHead) - 1);
  o = sizeof(kHead) - 1;
  for (size_t i = 0; i < n; ++i) {
    const unsigned char c = static_cast<unsigned char>(pin[i]);
    if (c == '"' || c == '\\') {
      frame[o++] = '\\';
      frame[o++] = static_cast<char>(c);
    } else if (c < 0x20) {
      static const char kHex[] = "0123456789abcdef";
      frame[o++] = '\\'; frame[o++] = 'u'; frame[o++] = '0'; frame[o++] = '0';
      frame[o++] = kHex[c >> 4]; frame[o++] = kHex[c & 15];
    } else {
      frame[o++] = static_cast<char>(c);
    }
  }
  frame[o++] = '"';
  frame[o++] = '}';
  frame[o++] = '\n';
  const int written = uart_write_bytes(kControllerUart, frame, o);
  volatile char *wipe = frame;
  for (size_t i = 0; i < sizeof(frame); ++i) wipe[i] = 0;
  if (written != static_cast<int>(o)) {
    Serial.println("[LINK] unlock write failed");
    linkStats.txFailures++;
    return false;
  }
  Serial.println("[LINK] unlock sent");  // never the PIN
  return true;
}

bool FidokeyLink::lockKey() {
  if (!connected()) return false;
  JsonDocument document;
  document["cmd"] = "lock";
  return writeCommand(document);
}

bool FidokeyLink::changePin(const String &oldPin, const String &newPin) {
  if (!connected() || oldPin.length() < 12 || newPin.length() < 12 ||
      oldPin.length() > 63 || newPin.length() > 63) {
    Serial.println("[LINK] PIN change rejected (length)");
    return false;
  }
  JsonDocument document;
  document["cmd"] = "pin_change";
  document["old"] = oldPin;
  document["new"] = newPin;
  return writeCommand(document);
}

bool FidokeyLink::connected() const {
  bool ok = false;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    ok = state.connected;
    xSemaphoreGive(stateMutex);
  }
  return ok;
}

bool FidokeyLink::hasPending() const {
  bool pending = false;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    pending = state.pending;
    xSemaphoreGive(stateMutex);
  }
  return pending;
}

bool FidokeyLink::snapshotInto(FidokeyState &out) const {
  if (!stateMutex || xSemaphoreTake(stateMutex, kMutexWait) != pdTRUE) return false;
  out = state;
  xSemaphoreGive(stateMutex);
  return true;
}

FidokeyState FidokeyLink::snapshot() const {
  FidokeyState result;
  if (stateMutex && xSemaphoreTake(stateMutex, kMutexWait) == pdTRUE) {
    result = state;
    xSemaphoreGive(stateMutex);
  }
  return result;
}

FidokeyLinkStats FidokeyLink::stats() const { return linkStats; }

uint32_t FidokeyLink::statusRev() const {
  uint32_t value = 0;
  if (stateMutex && xSemaphoreTake(stateMutex, 0) == pdTRUE) {
    value = s_statusRev;
    xSemaphoreGive(stateMutex);
  }
  return value;
}
