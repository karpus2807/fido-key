#include "fidokey_ui.h"
#include <cstdlib>

#include <cstring>
#include <lvgl.h>

#include "display_actions.h"
#include "hardware.h"

namespace {

constexpr int kWidth = 480;
constexpr int kHeight = 320;
constexpr int kStatusH = 36;
constexpr int kTabH = 44;
constexpr int kShadeH = 210;
constexpr int kTabW = 96;
constexpr int kTabCount = 5;

enum class Page { Home, Radio, RadioDsp, Codes, Settings };
constexpr int kOtpSlots = 30;

enum class HeapPhase {
  Idle,
  WifiOn,
  WifiOff,
  BleOn,
  BleOff,
  BothOn,
  BothOff,
  Done
};

lv_obj_t *clockLabel;
lv_obj_t *batIcon;
lv_obj_t *batLabel;
lv_obj_t *wifiIcon;
lv_obj_t *bleIcon;
lv_obj_t *uartIcon;
lv_obj_t *wifiBadge;
lv_obj_t *bleBadge;
lv_obj_t *wifiBadge1;
lv_obj_t *wifiBadge2;
lv_obj_t *bleBadge1;
lv_obj_t *bleBadge2;
lv_obj_t *shadeWifiLabel;
lv_obj_t *shadeBleLabel;
lv_obj_t *shadeDspWifiLabel;
lv_obj_t *shadeDspBleLabel;
lv_obj_t *shadeUartIcon;
lv_obj_t *shadeUartLabel;
lv_obj_t *shade;
lv_obj_t *scrim;
lv_obj_t *swShadeWifi;
lv_obj_t *swShadeBle;
lv_obj_t *swShadeDspWifi;
lv_obj_t *swShadeDspBle;
lv_obj_t *swShadeAuto;
lv_obj_t *shadeSlider;
lv_obj_t *shadeBrightLabel;
lv_obj_t *pageHost;
lv_obj_t *tabBar;
lv_obj_t *tabBtns[kTabCount];
lv_obj_t *kbToggle;
lv_obj_t *kbToggleLabel;
lv_obj_t *kbTarget;
bool kbArmed = false;
lv_obj_t *toast;
lv_obj_t *resetOverlay;
lv_obj_t *keyboard;
lv_obj_t *passwordBox;
lv_obj_t *userBox;
lv_obj_t *anonBox;
lv_obj_t *ssidBox;
lv_obj_t *ssidLabel;
lv_obj_t *scanList;
lv_obj_t *savedWifiList;
lv_obj_t *eapDropdown;
lv_obj_t *phase2Dropdown;
lv_obj_t *securityDropdown;
lv_obj_t *advancedBtn;
lv_obj_t *hiddenSwitch;
lv_obj_t *hiddenRow;
lv_obj_t *userRow;
lv_obj_t *advancedBox;
lv_obj_t *dspPasswordBox;
lv_obj_t *dspSsidLabel;
lv_obj_t *dspScanList;
lv_obj_t *bleScanList;
lv_obj_t *bleBondList;
lv_obj_t *blePairOverlay;
lv_obj_t *blePairTitle;
lv_obj_t *blePairDetail;
lv_obj_t *blePairKey;
lv_obj_t *blePairPassBox;
lv_obj_t *blePairAcceptBtn;
lv_obj_t *blePairRejectBtn;
lv_obj_t *blePairSendBtn;
lv_obj_t *bleConnCount;
lv_obj_t *dspStatusLabel;
lv_obj_t *fidoOverlay;
lv_obj_t *fidoTitle;
lv_obj_t *fidoDetail;
lv_obj_t *nameBox;
lv_obj_t *issuerBox;
lv_obj_t *secretBox;
lv_obj_t *kindSwitch;
lv_obj_t *enterSwitch;
int otpDetailIdx = -1;
lv_obj_t *otpDetailOverlay;
lv_obj_t *otpDetailIssuer;
lv_obj_t *otpDetailAccount;
lv_obj_t *otpDetailMeta;
lv_obj_t *otpDetailCode;
lv_obj_t *otpDetailCount;
lv_obj_t *pinOldBox;
lv_obj_t *pinNewBox;
lv_obj_t *pinConfirmBox;
int builtPinCustom = -1;   // which PIN card variant the Settings page was built with
lv_obj_t *cdOverlay;
lv_obj_t *cdNumber;
lv_obj_t *cdHint;
int cdShown = -2;
lv_obj_t *swS3Wifi;
lv_obj_t *swS3Sta;
lv_obj_t *swS3Ble;
lv_obj_t *swDspWifi;
lv_obj_t *swDspBle;
lv_obj_t *swAuto;
lv_obj_t *settingsSlider;
lv_obj_t *settingsBrightLabel;
lv_obj_t *sensSlider;
lv_obj_t *sensLabel;
lv_obj_t *ldrDebugLabel;
lv_obj_t *homeUsbValue;
lv_obj_t *homeSeValue;       // secure element (ATECC) card, shown only when the S3 reports it
lv_obj_t *offlineBanner;
bool codesBuiltConnected = false;
lv_obj_t *homeS3Value;
lv_obj_t *homeWifiValue;
lv_obj_t *homeBleValue;
lv_obj_t *homeClockValue;
lv_obj_t *homeInfoLine;
lv_obj_t *homeDspLine;
lv_obj_t *homeS3StaLine;
lv_obj_t *homeS3ApLine;
lv_obj_t *homeDspNetLine;
lv_obj_t *homeDspApLine;
lv_obj_t *radioStaLine;
lv_obj_t *radioApLine;
lv_obj_t *s3ApPassBox;
lv_obj_t *s3ApPassConfirm;
lv_obj_t *dspNetLine;
lv_obj_t *dspApLine;
lv_obj_t *dspApPassBox;
lv_obj_t *dspApPassConfirm;
lv_obj_t *swDspAp;
lv_obj_t *shadeNetLabel;
lv_obj_t *otpValueLabels[kOtpSlots];
lv_obj_t *otpCountLabels[kOtpSlots];
int otpShownCount = 0;
int codesNameCount = 0;
char codesNames[kOtpSlots][96];

Page page = Page::Home;
FidokeyState state;
DisplayRadioState dsp;
String pendingSsid;
String dspPendingSsid;
uint8_t pendingAuth = 0xFF;
bool pendingEnterprise = false;
bool pendingHidden = false;
bool addNetworkMode = false;
bool advancedOpen = false;
bool uiBusy = false;
bool shadeOpen = false;
bool brightnessSyncing = false;
bool radioSyncing = false;
bool scrollGesture = false;
bool s3WifiAwaiting = false;
bool s3WifiExpect = false;
uint32_t s3WifiUntil = 0;
bool s3StaAwaiting = false;
bool s3StaExpect = false;
uint32_t s3StaUntil = 0;
bool s3BleAwaiting = false;
bool s3BleExpect = false;
uint32_t s3BleUntil = 0;
HeapPhase heapPhase = HeapPhase::Idle;
int confirmDeleteIdx = -1;
uint32_t lastUiMs = 0;
uint32_t toastUntil = 0;
uint32_t resetUntil = 0;
bool resetCompleteShown = false;
uint32_t bootMs = 0;
uint32_t lastSignature = 0;
uint32_t lastLdrUiMs = 0;

const lv_color_t kBg = lv_color_hex(0x0B1220);
const lv_color_t kCard = lv_color_hex(0x162033);
const lv_color_t kBar = lv_color_hex(0x111827);
const lv_color_t kAccent = lv_color_hex(0x2DD4BF);
const lv_color_t kText = lv_color_hex(0xE5E7EB);
const lv_color_t kMuted = lv_color_hex(0x94A3B8);
const lv_color_t kDanger = lv_color_hex(0xF87171);
const lv_color_t kWarn = lv_color_hex(0xFBBF24);
const lv_color_t kOk = lv_color_hex(0x34D399);
const lv_color_t kShade = lv_color_hex(0x0F172A);

void logHeap(const char *tag) {
  Serial.printf("[HEAP] %s free=%u min=%u\n", tag,
                static_cast<unsigned>(ESP.getFreeHeap()),
                static_cast<unsigned>(ESP.getMinFreeHeap()));
}

void styleLabel(lv_obj_t *obj, const lv_font_t *font, lv_color_t color) {
  lv_obj_set_style_text_font(obj, font, 0);
  lv_obj_set_style_text_color(obj, color, 0);
}

lv_obj_t *makeLabel(lv_obj_t *parent, const char *text, const lv_font_t *font,
                    lv_color_t color) {
  if (!parent) return nullptr;
  lv_obj_t *obj = lv_label_create(parent);
  if (!obj) {
    Serial.println("[UI] lv_label_create failed (LVGL mem)");
    return nullptr;
  }
  lv_label_set_text(obj, text ? text : "");
  styleLabel(obj, font, color);
  return obj;
}

lv_obj_t *makeWrapped(lv_obj_t *parent, const char *text, const lv_font_t *font,
                      lv_color_t color) {
  lv_obj_t *obj = makeLabel(parent, text, font, color);
  if (!obj) return nullptr;
  lv_label_set_long_mode(obj, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(obj, LV_PCT(100));
  return obj;
}

void setSwitch(lv_obj_t *sw, bool on) {
  if (!sw) return;
  const bool already = lv_obj_has_state(sw, LV_STATE_CHECKED);
  if (already == on) return;
  if (on) lv_obj_add_state(sw, LV_STATE_CHECKED);
  else lv_obj_clear_state(sw, LV_STATE_CHECKED);
}

bool keyboardVisible() {
  return keyboard && !lv_obj_has_flag(keyboard, LV_OBJ_FLAG_HIDDEN);
}

// True while a finger is down. Live (S3-driven) rebuilds of lists and pages
// are deferred until release so an update never deletes the widget that is
// being pressed or scrolled; the next loop iteration retries.
bool touchActive() {
  for (lv_indev_t *dev = lv_indev_get_next(nullptr); dev; dev = lv_indev_get_next(dev)) {
    if (lv_indev_get_type(dev) == LV_INDEV_TYPE_POINTER && dev->proc.state == LV_INDEV_STATE_PR)
      return true;
  }
  return false;
}

constexpr int kKbH = 140;
constexpr int kKbToggleW = 36;
constexpr int kKbToggleH = 28;

void layoutKbToggle();
void armKeyboard(lv_obj_t *target);

void hideKeyboard() {
  if (keyboard) lv_obj_add_flag(keyboard, LV_OBJ_FLAG_HIDDEN);
  if (tabBar) lv_obj_clear_flag(tabBar, LV_OBJ_FLAG_HIDDEN);
  layoutKbToggle();
}

void showKeyboard(lv_obj_t *target) {
  if (!keyboard) return;
  if (target) {
    kbTarget = target;
    lv_keyboard_set_textarea(keyboard, target);
  }
  kbArmed = true;
  lv_obj_clear_flag(keyboard, LV_OBJ_FLAG_HIDDEN);
  if (tabBar) lv_obj_add_flag(tabBar, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(keyboard);
  layoutKbToggle();
}

void disarmKeyboard() {
  hideKeyboard();
  kbArmed = false;
  kbTarget = nullptr;
  layoutKbToggle();
}

void layoutKbToggle() {
  if (!kbToggle || !kbToggleLabel) return;
  const bool fidoUp = fidoOverlay && !lv_obj_has_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN);
  if (!kbArmed || fidoUp) {
    lv_obj_add_flag(kbToggle, LV_OBJ_FLAG_HIDDEN);
    lv_obj_clear_flag(kbToggle, LV_OBJ_FLAG_CLICKABLE);
    return;
  }
  /* Right side, just above Settings when the tab bar is visible; just above
   * the keyboard when it is open, so the toggle stays tappable. */
  const bool open = keyboardVisible();
  const int x = kWidth - kKbToggleW - 8;
  const int y = open ? (kHeight - kKbH - kKbToggleH - 4)
                     : (kHeight - kTabH - kKbToggleH - 4);
  lv_obj_set_pos(kbToggle, x, y);
  lv_label_set_text(kbToggleLabel, open ? LV_SYMBOL_DOWN : LV_SYMBOL_KEYBOARD);
  lv_obj_add_flag(kbToggle, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(kbToggle, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(kbToggle);
}

void onKbToggle(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_CLICKED) return;
  if (!kbArmed) return;
  if (keyboardVisible()) hideKeyboard();
  else showKeyboard(kbTarget);
}

void armKeyboard(lv_obj_t *target) {
  if (target) kbTarget = target;
  kbArmed = true;
  showKeyboard(target);
}

void updateCountdownOverlay() {
  if (!cdOverlay) return;
  const int n = state.resetCountdown;
  if (n == cdShown) return;
  cdShown = n;
  if (n < 0) {
    lv_obj_add_flag(cdOverlay, LV_OBJ_FLAG_HIDDEN);
    return;
  }
  if (n == 0) {
    lv_label_set_text(cdNumber, "0");
    lv_label_set_text(cdHint, "Release BOOT now to factory reset");
  } else {
    lv_label_set_text_fmt(cdNumber, "%d", n);
    lv_label_set_text(cdHint, "Factory reset: keep holding BOOT\nRelease early to cancel");
  }
  lv_obj_clear_flag(cdOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(cdOverlay);
}

void hideResetCompleteBanner() {
  if (resetOverlay) lv_obj_add_flag(resetOverlay, LV_OBJ_FLAG_HIDDEN);
  resetUntil = 0;
}

void showResetCompleteBanner() {
  if (!resetOverlay || resetCompleteShown) return;
  resetCompleteShown = true;
  lv_obj_clear_flag(resetOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(resetOverlay);
  resetUntil = millis() + 5000;
}

void onResetCompleteTap(lv_event_t *) {
  hideResetCompleteBanner();
}

void showToast(const char *text, bool error) {
  if (!toast || !text || !text[0]) return;
  lv_label_set_text(toast, text);
  lv_label_set_long_mode(toast, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(toast, 440);
  lv_obj_set_style_text_align(toast, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_color(toast, error ? kDanger : kOk, 0);
  lv_obj_clear_flag(toast, LV_OBJ_FLAG_HIDDEN);
  lv_obj_align(toast, LV_ALIGN_BOTTOM_MID, 0, -(kTabH + 4));
  toastUntil = millis() + 3200;
}

void showRadioError(const String &message, const char *fallback) {
  showToast(message.isEmpty() ? fallback : message.c_str(), true);
}

void syncBrightnessWidgets();
void closeShade();
void openShade();
void renderPage();
void updateStatusBar();
void syncRadioSwitches();
void refreshLiveStatus();
void hideOtpDetail();
void showOtpDetail(int idx, bool typeCode);
void fillOtpDetail();
void createOtpDetailOverlay(lv_obj_t *root);
void attachTextInput(lv_obj_t *ta);
void syncJoinForm();
bool isEnterpriseAuth(uint8_t auth);
const char *securitySuffix(const FidokeyNetwork *net);
void onAddNetwork(lv_event_t *);
void onAdvanced(lv_event_t *);
void onSecurityChanged(lv_event_t *);
void onScanBle(lv_event_t *);
void onBleDevice(lv_event_t *);
void onForgetBle(lv_event_t *);
void onForgetWifi(lv_event_t *);
void onSelectSavedWifi(lv_event_t *);
void fillSavedWifiList();
void onBlePairAccept(lv_event_t *);
void onBlePairReject(lv_event_t *);
void onBlePasskeySend(lv_event_t *);
void fillBleLists();
void updateBlePairOverlay();

void shadeAnimReady(lv_anim_t *anim) {
  (void)anim;
  if (!shadeOpen && scrim) lv_obj_add_flag(scrim, LV_OBJ_FLAG_HIDDEN);
}

void animateShade(int toY) {
  if (!shade) return;
  lv_anim_t anim;
  lv_anim_init(&anim);
  lv_anim_set_var(&anim, shade);
  lv_anim_set_values(&anim, lv_obj_get_y(shade), toY);
  lv_anim_set_time(&anim, 120);
  lv_anim_set_path_cb(&anim, lv_anim_path_ease_out);
  lv_anim_set_exec_cb(&anim, [](void *var, int32_t value) {
    lv_obj_set_y(static_cast<lv_obj_t *>(var), value);
  });
  lv_anim_set_ready_cb(&anim, shadeAnimReady);
  lv_anim_start(&anim);
}

void openShade() {
  if (!shade || !scrim) return;
  disarmKeyboard();
  shadeOpen = true;
  syncRadioSwitches();
  setSwitch(swShadeAuto, autoBrightnessEnabled());
  syncBrightnessWidgets();
  lv_obj_clear_flag(scrim, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(scrim);
  lv_obj_move_foreground(shade);
  animateShade(kStatusH);
}

void closeShade() {
  if (!shade || !shadeOpen) return;
  shadeOpen = false;
  animateShade(-kShadeH);
}

void onStatusBar(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_CLICKED) return;
  if (shadeOpen) closeShade();
  else openShade();
}

void onScrim(lv_event_t *) { closeShade(); }

void syncBrightnessWidgets() {
  const int value = currentBrightness();
  const int percent = value * 100 / 255;
  brightnessSyncing = true;
  auto syncSlider = [&](lv_obj_t *slider) {
    if (!slider) return;
    lv_slider_set_value(slider, value, LV_ANIM_OFF);
    if (autoBrightnessEnabled()) lv_obj_add_state(slider, LV_STATE_DISABLED);
    else lv_obj_clear_state(slider, LV_STATE_DISABLED);
  };
  syncSlider(shadeSlider);
  syncSlider(settingsSlider);
  brightnessSyncing = false;
  char line[32];
  snprintf(line, sizeof(line), "Brightness %d%%", percent);
  if (shadeBrightLabel) lv_label_set_text(shadeBrightLabel, line);
  if (settingsBrightLabel) lv_label_set_text(settingsBrightLabel, line);
}

void onAutoToggle(lv_event_t *event) {
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  setAutoBrightness(on);
  setSwitch(swShadeAuto, on);
  setSwitch(swAuto, on);
  syncBrightnessWidgets();
}

void refreshSensLabel() {
  if (!sensLabel) return;
  char line[40];
  snprintf(line, sizeof(line), "Sensitivity %d / 10", ldrSensitivity());
  lv_label_set_text(sensLabel, line);
}

void refreshLdrDebug() {
  if (!ldrDebugLabel) return;
  char line[64];
  snprintf(line, sizeof(line), "LDR raw %d   min %d   max %d", lastLdrRaw(),
           ldrSessionMin(), ldrSessionMax());
  lv_label_set_text(ldrDebugLabel, line);
}

void onLdrRangeReset(lv_event_t *) __attribute__((unused));
void onLdrRangeReset(lv_event_t *) {
  ldrResetSessionRange();
  refreshLdrDebug();
}

void onSensSlider(lv_event_t *event) __attribute__((unused));
void onSensSlider(lv_event_t *event) {
  if (brightnessSyncing) return;
  setLdrSensitivity(static_cast<int>(lv_slider_get_value(lv_event_get_target(event))));
  refreshSensLabel();
}

void onBrightSlider(lv_event_t *event) {
  // Programmatic slider updates (auto-brightness sync) used to fire this
  // callback and immediately turn auto off after the first LDR change.
  if (brightnessSyncing) return;
  if (autoBrightnessEnabled()) {
    setAutoBrightness(false);
    setSwitch(swShadeAuto, false);
    setSwitch(swAuto, false);
  }
  setDisplayBrightness(static_cast<int>(lv_slider_get_value(lv_event_get_target(event))));
  syncBrightnessWidgets();
}

void onWifiToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetWifi(on)) {
    radioSyncing = true;
    setSwitch(swS3Wifi, state.connected && state.ap);
    setSwitch(swShadeWifi, state.connected && state.ap);
    radioSyncing = false;
    showToast(state.connected ? "S3 Wi-Fi command failed" : "S3 is offline", true);
    return;
  }
  s3WifiAwaiting = true;
  s3WifiExpect = on;
  s3WifiUntil = millis() + 2500;
  displayRefresh();
}

void onStaToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetSta(on)) {
    radioSyncing = true;
    setSwitch(swS3Sta, state.connected && state.staEnabled);
    radioSyncing = false;
    showToast(state.connected ? "S3 station Wi-Fi command failed" : "S3 is offline", true);
    return;
  }
  s3StaAwaiting = true;
  s3StaExpect = on;
  s3StaUntil = millis() + 2500;
  displayRefresh();
}

void onBleToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetBle(on)) {
    radioSyncing = true;
    setSwitch(swS3Ble, state.connected && state.bleEnabled);
    setSwitch(swShadeBle, state.connected && state.bleEnabled);
    radioSyncing = false;
    showToast(state.connected ? "S3 Bluetooth command failed" : "S3 is offline", true);
    return;
  }
  s3BleAwaiting = true;
  s3BleExpect = on;
  s3BleUntil = millis() + 2500;
  displayRefresh();
}

void onDspWifiToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetDspWifi(on)) {
    dsp = displayRadioSnapshot();
    radioSyncing = true;
    setSwitch(swDspWifi, false);
    setSwitch(swShadeDspWifi, false);
    radioSyncing = false;
    showRadioError(dsp.lastError, "Display Wi-Fi failed");
    return;
  }
  dsp = displayRadioSnapshot();
  radioSyncing = true;
  setSwitch(swDspWifi, dsp.wifiEnabled);
  setSwitch(swShadeDspWifi, dsp.wifiEnabled);
  radioSyncing = false;
  updateStatusBar();
  if (dspStatusLabel) {
    const char *st = dsp.status.c_str();
    if (strcmp(lv_label_get_text(dspStatusLabel), st) != 0)
      lv_label_set_text(dspStatusLabel, st);
  }
}

void onDspBleToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetDspBle(on)) {
    dsp = displayRadioSnapshot();
    radioSyncing = true;
    setSwitch(swDspBle, false);
    setSwitch(swShadeDspBle, false);
    radioSyncing = false;
    showRadioError(dsp.lastError, "Display Bluetooth failed");
    return;
  }
  dsp = displayRadioSnapshot();
  radioSyncing = true;
  setSwitch(swDspBle, dsp.bleEnabled);
  setSwitch(swShadeDspBle, dsp.bleEnabled);
  radioSyncing = false;
  updateStatusBar();
  if (dspStatusLabel) lv_label_set_text(dspStatusLabel, dsp.status.c_str());
}


void zeroTextArea(lv_obj_t *box) {
  if (box) lv_textarea_set_text(box, "");
}

void formatS3StaLine(char *buf, size_t n) {
  if (!state.connected) {
    snprintf(buf, n, "STA: S3 offline");
    return;
  }
  if (!state.netReported) {
    snprintf(buf, n, "STA: Wi-Fi not reported by S3");
    return;
  }
  if (state.station) {
    const char *ssid = state.staSsid.length() ? state.staSsid.c_str() : "(ssid unknown)";
    const char *ip = state.staIp.length() ? state.staIp.c_str()
                    : (state.ip.length() ? state.ip.c_str() : "--");
    if (state.staGateway.length())
      snprintf(buf, n, "STA: %s  %s  %ddBm  gw %s", ssid, ip, state.rssi,
               state.staGateway.c_str());
    else
      snprintf(buf, n, "STA: %s  %s  %ddBm", ssid, ip, state.rssi);
    return;
  }
  if (state.staOn && state.staSsid.length())
    snprintf(buf, n, "STA: connecting to %s", state.staSsid.c_str());
  else
    snprintf(buf, n, "STA: not connected");
}

void formatS3ApLine(char *buf, size_t n) {
  const char *ssid = state.apSsid.length() ? state.apSsid.c_str() : "Fidokey AP";
  if (!state.connected) {
    snprintf(buf, n, "SoftAP: S3 offline");
    return;
  }
  if (!state.netReported) {
    snprintf(buf, n, "SoftAP: not reported by S3");
    return;
  }
  if (state.ap) {
    const char *ip = state.apIp.length() ? state.apIp.c_str() : "--";
    snprintf(buf, n, "SoftAP: %s  %s  %d client%s", ssid, ip, state.apClients,
             state.apClients == 1 ? "" : "s");
  } else {
    snprintf(buf, n, "SoftAP: off  (%s)", ssid);
  }
}

void formatDspNetLine(char *buf, size_t n) {
  if (dsp.wifiConnected) {
    const char *ssid = dsp.ssid.length() ? dsp.ssid.c_str() : "(ssid unknown)";
    const char *ip = dsp.ip.length() ? dsp.ip.c_str() : "--";
    if (dsp.gateway.length())
      snprintf(buf, n, "STA: %s  %s  %ddBm  gw %s", ssid, ip, dsp.rssi,
               dsp.gateway.c_str());
    else
      snprintf(buf, n, "STA: %s  %s  %ddBm", ssid, ip, dsp.rssi);
  } else if (dsp.wifiEnabled) {
    snprintf(buf, n, "STA: on, not connected");
  } else {
    snprintf(buf, n, "STA: off");
  }
}

void formatDspApLine(char *buf, size_t n) {
  const char *ssid = dsp.apSsid.length() ? dsp.apSsid.c_str() : "Fidokey-DSP";
  if (dsp.apEnabled) {
    const char *ip = dsp.apIp.length() ? dsp.apIp.c_str() : "--";
    snprintf(buf, n, "SoftAP: %s  %s  %d client%s", ssid, ip, dsp.apClients,
             dsp.apClients == 1 ? "" : "s");
  } else if (dsp.apPassSet) {
    snprintf(buf, n, "SoftAP: off  (%s)", ssid);
  } else {
    snprintf(buf, n, "SoftAP: off  (set a password to enable)");
  }
}

void refreshNetworkDetails() {
  char line[160];
  formatS3StaLine(line, sizeof(line));
  if (homeS3StaLine && strcmp(lv_label_get_text(homeS3StaLine), line) != 0)
    lv_label_set_text(homeS3StaLine, line);
  if (radioStaLine && strcmp(lv_label_get_text(radioStaLine), line) != 0)
    lv_label_set_text(radioStaLine, line);
  formatS3ApLine(line, sizeof(line));
  if (homeS3ApLine && strcmp(lv_label_get_text(homeS3ApLine), line) != 0)
    lv_label_set_text(homeS3ApLine, line);
  if (radioApLine && strcmp(lv_label_get_text(radioApLine), line) != 0)
    lv_label_set_text(radioApLine, line);
  formatDspNetLine(line, sizeof(line));
  if (homeDspNetLine && strcmp(lv_label_get_text(homeDspNetLine), line) != 0)
    lv_label_set_text(homeDspNetLine, line);
  if (dspNetLine && strcmp(lv_label_get_text(dspNetLine), line) != 0)
    lv_label_set_text(dspNetLine, line);
  formatDspApLine(line, sizeof(line));
  if (homeDspApLine && strcmp(lv_label_get_text(homeDspApLine), line) != 0)
    lv_label_set_text(homeDspApLine, line);
  if (dspApLine && strcmp(lv_label_get_text(dspApLine), line) != 0)
    lv_label_set_text(dspApLine, line);
  if (shadeNetLabel) {
    char shade[160];
    formatS3StaLine(line, sizeof(line));
    char ap[96];
    formatS3ApLine(ap, sizeof(ap));
    snprintf(shade, sizeof(shade), "%s  |  %s", line, ap);
    if (strcmp(lv_label_get_text(shadeNetLabel), shade) != 0)
      lv_label_set_text(shadeNetLabel, shade);
  }
}

lv_obj_t *makePasswordBox(lv_obj_t *parent, const char *placeholder) {
  lv_obj_t *box = lv_textarea_create(parent);
  lv_obj_set_width(box, LV_PCT(100));
  lv_obj_set_height(box, 36);
  lv_textarea_set_password_mode(box, true);
  lv_textarea_set_one_line(box, true);
  lv_textarea_set_max_length(box, 64);
  lv_textarea_set_placeholder_text(box, placeholder);
  attachTextInput(box);
  return box;
}

void onS3ApPassApply(lv_event_t *) {
  const char *a = s3ApPassBox ? lv_textarea_get_text(s3ApPassBox) : "";
  const char *b = s3ApPassConfirm ? lv_textarea_get_text(s3ApPassConfirm) : "";
  if (!a || strlen(a) < 8 || strlen(a) > 64) {
    showToast("SoftAP password must be 8–64 characters", true);
    return;
  }
  if (!b || strcmp(a, b) != 0) {
    showToast("SoftAP passwords do not match", true);
    return;
  }
  const bool ok = displaySetApPassword(a);
  zeroTextArea(s3ApPassBox);
  zeroTextArea(s3ApPassConfirm);
  hideKeyboard();
  showToast(ok ? "S3 SoftAP password sent" : "Could not send SoftAP password", !ok);
}

void onDspApPassApply(lv_event_t *) {
  const char *a = dspApPassBox ? lv_textarea_get_text(dspApPassBox) : "";
  const char *b = dspApPassConfirm ? lv_textarea_get_text(dspApPassConfirm) : "";
  if (!a || strlen(a) < 8 || strlen(a) > 64) {
    showToast("SoftAP password must be 8–64 characters", true);
    return;
  }
  if (!b || strcmp(a, b) != 0) {
    showToast("SoftAP passwords do not match", true);
    return;
  }
  const bool ok = displaySetDspApPassword(a);
  zeroTextArea(dspApPassBox);
  zeroTextArea(dspApPassConfirm);
  hideKeyboard();
  dsp = displayRadioSnapshot();
  refreshNetworkDetails();
  showToast(ok ? "Display SoftAP password saved" :
            (dsp.lastError.length() ? dsp.lastError.c_str()
                                    : "Display SoftAP password failed"),
            !ok);
}

void onDspApToggle(lv_event_t *event) {
  if (radioSyncing) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (!displaySetDspAp(on)) {
    dsp = displayRadioSnapshot();
    radioSyncing = true;
    setSwitch(swDspAp, false);
    radioSyncing = false;
    showRadioError(dsp.lastError, "Display SoftAP failed");
    return;
  }
  dsp = displayRadioSnapshot();
  radioSyncing = true;
  setSwitch(swDspAp, dsp.apEnabled);
  radioSyncing = false;
  refreshNetworkDetails();
  if (dspStatusLabel) lv_label_set_text(dspStatusLabel, dsp.status.c_str());
}

void highlightTabs() {
  for (int i = 0; i < kTabCount; i++) {
    if (!tabBtns[i]) continue;
    if (static_cast<int>(page) == i) lv_obj_add_state(tabBtns[i], LV_STATE_CHECKED);
    else lv_obj_clear_state(tabBtns[i], LV_STATE_CHECKED);
  }
}

void logLvglMem(const char *tag) {
  lv_mem_monitor_t mon = {};
  lv_mem_monitor(&mon);
  Serial.printf("[HEAP] lvgl %s used=%u free=%u frag=%u%% heap=%u min=%u\n",
                tag ? tag : "?",
                static_cast<unsigned>(mon.total_size - mon.free_size),
                static_cast<unsigned>(mon.free_size),
                static_cast<unsigned>(mon.frag_pct),
                static_cast<unsigned>(ESP.getFreeHeap()),
                static_cast<unsigned>(ESP.getMinFreeHeap()));
}

void onTab(lv_event_t *event) {
  page = static_cast<Page>(reinterpret_cast<uintptr_t>(lv_event_get_user_data(event)));
  Serial.printf("[UI] tab %d\n", static_cast<int>(page));
  disarmKeyboard();
  closeShade();
  pendingSsid.clear();
  dspPendingSsid.clear();
  pendingEnterprise = false;
  pendingHidden = false;
  pendingAuth = 0xFF;
  addNetworkMode = false;
  advancedOpen = false;
  confirmDeleteIdx = -1;
  hideOtpDetail();
  renderPage();
  if (page == Page::Codes) displayRefresh();
}

lv_obj_t *makeTab(lv_obj_t *parent, const char *caption, int x, Page value) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_pos(btn, x, 0);
  lv_obj_set_size(btn, kTabW, kTabH);
  lv_obj_set_style_radius(btn, 0, 0);
  lv_obj_set_style_shadow_width(btn, 0, 0);
  lv_obj_set_style_border_width(btn, 0, 0);
  lv_obj_set_style_bg_color(btn, kBar, 0);
  lv_obj_set_style_bg_color(btn, lv_color_hex(0x1F3A4D), LV_STATE_CHECKED);
  lv_obj_t *label = makeLabel(btn, caption, &lv_font_montserrat_12, kText);
  lv_obj_center(label);
  lv_obj_add_event_cb(btn, onTab, LV_EVENT_CLICKED,
                      reinterpret_cast<void *>(static_cast<uintptr_t>(value)));
  return btn;
}

void clearHost() {
  // The keyboard keeps a raw pointer to its textarea; detach before the
  // textarea is deleted so it can never dangle.
  if (keyboard) lv_keyboard_set_textarea(keyboard, nullptr);
  if (pageHost) lv_obj_clean(pageHost);
  passwordBox = userBox = anonBox = ssidBox = ssidLabel = scanList = savedWifiList = nullptr;
  eapDropdown = phase2Dropdown = securityDropdown = advancedBtn = hiddenSwitch = nullptr;
  userRow = advancedBox = hiddenRow = nullptr;
  dspPasswordBox = dspSsidLabel = dspScanList = dspStatusLabel = nullptr;
  homeS3StaLine = homeS3ApLine = homeDspNetLine = homeDspApLine = nullptr;
  radioStaLine = radioApLine = s3ApPassBox = s3ApPassConfirm = nullptr;
  dspNetLine = dspApLine = dspApPassBox = dspApPassConfirm = nullptr;
  swDspAp = nullptr;
  bleScanList = bleBondList = nullptr;
  nameBox = issuerBox = secretBox = kindSwitch = enterSwitch = pinOldBox = pinNewBox = pinConfirmBox = nullptr;
  builtPinCustom = -1;
  swS3Wifi = swS3Sta = swS3Ble = swDspWifi = swDspBle = nullptr;
  swAuto = settingsSlider = settingsBrightLabel = nullptr;
  sensSlider = sensLabel = ldrDebugLabel = nullptr;
  homeUsbValue = homeS3Value = homeWifiValue = homeBleValue = homeClockValue = homeSeValue = nullptr;
  homeInfoLine = homeDspLine = nullptr;
  otpShownCount = 0;
  for (int i = 0; i < kOtpSlots; i++) otpValueLabels[i] = otpCountLabels[i] = nullptr;
}

void onScrollerGesture(lv_event_t *event) {
  const lv_event_code_t code = lv_event_get_code(event);
  if (code == LV_EVENT_PRESSED) scrollGesture = false;
  else if (code == LV_EVENT_SCROLL_BEGIN) scrollGesture = true;
}

void onTextInputClicked(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_CLICKED) return;
  if (scrollGesture) return;
  lv_indev_t *indev = lv_indev_get_act();
  if (indev && lv_indev_get_scroll_obj(indev)) return;
  if (indev) {
    lv_point_t vect = {0, 0};
    lv_indev_get_vect(indev, &vect);
    if (vect.x > 8 || vect.x < -8 || vect.y > 8 || vect.y < -8) return;
  }
  lv_obj_t *ta = lv_event_get_target(event);
  if (ta) armKeyboard(ta);
}

void onTextInputFocused(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_FOCUSED) return;
  lv_obj_t *ta = lv_event_get_target(event);
  if (ta) armKeyboard(ta);
}

void attachTextInput(lv_obj_t *ta) {
  if (!ta) return;
  lv_obj_clear_flag(ta, LV_OBJ_FLAG_SCROLL_ON_FOCUS);
  lv_obj_clear_flag(ta, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_event_cb(ta, onTextInputClicked, LV_EVENT_CLICKED, nullptr);
  lv_obj_add_event_cb(ta, onTextInputFocused, LV_EVENT_FOCUSED, nullptr);
}

void configureScroller(lv_obj_t *obj) {
  lv_obj_add_flag(obj, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_scroll_dir(obj, LV_DIR_VER);
  lv_obj_set_scrollbar_mode(obj, LV_SCROLLBAR_MODE_AUTO);
  lv_obj_set_flex_flow(obj, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(obj, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START);
  lv_obj_set_style_pad_row(obj, 8, 0);
  lv_obj_set_style_pad_right(obj, 56, 0);
  lv_obj_set_style_anim_time(obj, 120, 0);
  lv_obj_clear_flag(obj, LV_OBJ_FLAG_SCROLL_ON_FOCUS);
  lv_obj_add_event_cb(obj, onScrollerGesture, LV_EVENT_PRESSED, nullptr);
  lv_obj_add_event_cb(obj, onScrollerGesture, LV_EVENT_SCROLL_BEGIN, nullptr);
}

lv_obj_t *makeCard(lv_obj_t *parent) {
  if (!parent) return nullptr;
  lv_obj_t *card = lv_obj_create(parent);
  if (!card) {
    Serial.println("[UI] makeCard failed (LVGL mem)");
    return nullptr;
  }
  lv_obj_set_width(card, LV_PCT(100));
  lv_obj_set_height(card, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(card, kCard, 0);
  lv_obj_set_style_bg_opa(card, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(card, 0, 0);
  lv_obj_set_style_radius(card, 4, 0);
  lv_obj_set_style_shadow_width(card, 0, 0);
  lv_obj_set_style_pad_all(card, 10, 0);
  lv_obj_set_style_pad_row(card, 6, 0);
  lv_obj_set_flex_flow(card, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(card, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START);
  lv_obj_clear_flag(card, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(card, LV_OBJ_FLAG_CLICK_FOCUSABLE);
  return card;
}

lv_obj_t *makeRow(lv_obj_t *parent) {
  if (!parent) return nullptr;
  lv_obj_t *row = lv_obj_create(parent);
  if (!row) {
    Serial.println("[UI] makeRow failed (LVGL mem)");
    return nullptr;
  }
  lv_obj_set_width(row, LV_PCT(100));
  lv_obj_set_height(row, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(row, 0, 0);
  lv_obj_set_style_pad_all(row, 0, 0);
  lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_clear_flag(row, LV_OBJ_FLAG_SCROLLABLE);
  return row;
}

lv_obj_t *makeAction(lv_obj_t *parent, const char *caption, int w, lv_color_t bg,
                     lv_event_cb_t cb, void *user) {
  if (!parent) return nullptr;
  lv_obj_t *btn = lv_btn_create(parent);
  if (!btn) {
    Serial.println("[UI] makeAction failed (LVGL mem)");
    return nullptr;
  }
  lv_obj_set_size(btn, w, 36);
  lv_obj_set_style_radius(btn, 4, 0);
  lv_obj_set_style_shadow_width(btn, 0, 0);
  lv_obj_set_style_bg_color(btn, bg, 0);
  lv_obj_t *label = makeLabel(btn, caption, &lv_font_montserrat_14, kBg);
  lv_obj_center(label);
  if (cb) lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, user);
  return btn;
}

void dismissFidoRequestOverlay() {
  if (!fidoOverlay) return;
  lv_obj_add_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_clear_flag(fidoOverlay, LV_OBJ_FLAG_CLICKABLE);
}

void onApprove(lv_event_t *) {
  Serial.println("[FIDO] Approve tapped");
  if (displayApproveRequest()) {
    showToast("Approval sent", false);
    dismissFidoRequestOverlay();
  } else {
    showToast("Could not send approval", true);
  }
}

void onReject(lv_event_t *) {
  Serial.println("[FIDO] Reject tapped");
  if (displayRejectRequest()) {
    showToast("Rejection sent", false);
    dismissFidoRequestOverlay();
  } else {
    showToast("Could not send rejection", true);
  }
}

void onScan(lv_event_t *) {
  showToast("Scanning Wi-Fi...", false);
  displayScanWifi();
}

void onScanBle(lv_event_t *) {
  if (!state.connected || !state.bleEnabled) {
    showToast("Turn S3 Bluetooth on first", true);
    return;
  }
  if (displayScanBle()) showToast("Scanning Bluetooth...", false);
  else showToast("Bluetooth scan failed", true);
}

void onBleDevice(lv_event_t *event) {
  const char *addr = static_cast<char *>(lv_event_get_user_data(event));
  if (!addr || !addr[0]) return;
  if (!state.bleEnabled) {
    showToast("Turn S3 Bluetooth on first", true);
    return;
  }
  if (displayConnectBle(addr)) showToast("Connecting Bluetooth...", false);
  else showToast("Bluetooth connect failed", true);
}

void onForgetBle(lv_event_t *event) {
  const char *addr = static_cast<char *>(lv_event_get_user_data(event));
  if (!addr || !addr[0]) return;
  static String confirmAddr;
  if (confirmAddr != addr) {
    confirmAddr = addr;
    showToast("Tap Forget again to confirm", false);
    return;
  }
  confirmAddr.clear();
  if (displayForgetBle(addr)) showToast("Forgetting Bluetooth device...", false);
  else showToast("Forget failed", true);
}

void onSelectSavedWifi(lv_event_t *event) {
  const char *ssid = static_cast<char *>(lv_event_get_user_data(event));
  if (!ssid || !ssid[0]) return;
  if (displayConnectWifi(ssid, "")) showToast("Connecting to saved Wi-Fi...", false);
  else showToast("Wi-Fi connect failed", true);
}

void onForgetWifi(lv_event_t *event) {
  const char *ssid = static_cast<char *>(lv_event_get_user_data(event));
  if (!ssid || !ssid[0]) return;
  static String confirmSsid;
  if (confirmSsid != ssid) {
    confirmSsid = ssid;
    showToast("Tap Forget again to confirm", false);
    return;
  }
  confirmSsid.clear();
  if (displayForgetWifi(ssid)) showToast("Removing saved Wi-Fi...", false);
  else showToast("Forget failed", true);
}

void onBlePairAccept(lv_event_t *) {
  if (displayBlePair(true)) showToast("Accepting pairing...", false);
  else showToast("Pairing reply failed", true);
}

void onBlePairReject(lv_event_t *) {
  if (displayBlePair(false)) showToast("Rejecting pairing...", false);
  else showToast("Pairing reply failed", true);
}

void onBlePasskeySend(lv_event_t *) {
  if (!blePairPassBox) return;
  const char *text = lv_textarea_get_text(blePairPassBox);
  if (!text || !text[0]) {
    showToast("Enter the 6-digit passkey", true);
    return;
  }
  char *end = nullptr;
  unsigned long value = strtoul(text, &end, 10);
  if (!end || *end || value > 999999) {
    showToast("Passkey must be 0-999999", true);
    return;
  }
  if (displayBlePasskey(static_cast<uint32_t>(value))) {
    showToast("Sending passkey...", false);
    lv_textarea_set_text(blePairPassBox, "");
    hideKeyboard();
  } else {
    showToast("Passkey send failed", true);
  }
}

void onDisconnect(lv_event_t *) { displayDisconnectWifi(); }
void onReconnect(lv_event_t *) { displayReconnect(); }
void onRefresh(lv_event_t *) { displayRefresh(); }

void onAdvanced(lv_event_t *) {
  if (!pendingEnterprise && !addNetworkMode) return;
  advancedOpen = !advancedOpen;
  if (advancedBtn) {
    lv_obj_t *lab = lv_obj_get_child(advancedBtn, 0);
    if (lab) lv_label_set_text(lab, advancedOpen ? "Advanced <<" : "Advanced");
  }
  syncJoinForm();
}

void onAddNetwork(lv_event_t *) {
  addNetworkMode = true;
  pendingSsid = "";
  pendingEnterprise = false;
  pendingHidden = false;
  pendingAuth = 0xFF;
  advancedOpen = false;
  if (ssidLabel) lv_label_set_text(ssidLabel, "SSID: (type below for a hidden or new network)");
  if (ssidBox) lv_textarea_set_text(ssidBox, "");
  if (passwordBox) lv_textarea_set_text(passwordBox, "");
  if (userBox) lv_textarea_set_text(userBox, "");
  if (anonBox) lv_textarea_set_text(anonBox, "");
  if (securityDropdown) lv_dropdown_set_selected(securityDropdown, 0);
  if (hiddenSwitch) lv_obj_clear_state(hiddenSwitch, LV_STATE_CHECKED);
  syncJoinForm();
  if (ssidBox) showKeyboard(ssidBox);
}

void onSecurityChanged(lv_event_t *) {
  if (!securityDropdown) return;
  const uint16_t sel = lv_dropdown_get_selected(securityDropdown);
  // 0 password, 1 open, 2 enterprise, 3 WEP
  pendingEnterprise = (sel == 2);
  pendingAuth = sel == 1 ? 0 : (sel == 3 ? 1 : (sel == 2 ? 5 : 0xFF));
  if (!pendingEnterprise) advancedOpen = false;
  syncJoinForm();
}

void onConnect(lv_event_t *) {
  WifiJoin join;
  if (addNetworkMode && ssidBox) join.ssid = lv_textarea_get_text(ssidBox);
  else join.ssid = pendingSsid;
  if (join.ssid.isEmpty()) {
    showToast("Choose or type an SSID", true);
    return;
  }
  if (passwordBox) join.password = lv_textarea_get_text(passwordBox);
  if (userBox) {
    join.username = lv_textarea_get_text(userBox);
    join.identity = join.username;
  }
  if (anonBox) join.anonymous = lv_textarea_get_text(anonBox);
  join.enterprise = pendingEnterprise;
  join.hidden = pendingHidden ||
                (addNetworkMode && hiddenSwitch &&
                 lv_obj_has_state(hiddenSwitch, LV_STATE_CHECKED));
  join.authmode = pendingAuth;
  if (eapDropdown) join.eap = lv_dropdown_get_selected(eapDropdown) == 1 ? 1 : 0;
  if (phase2Dropdown) join.phase2 = lv_dropdown_get_selected(phase2Dropdown) == 1 ? 1 : 0;
  if (join.enterprise && join.username.isEmpty()) {
    showToast("Enterprise needs a username", true);
    return;
  }
  if (join.enterprise && join.password.isEmpty()) {
    showToast("Enterprise needs a password", true);
    return;
  }
  if (displayConnectWifi(join)) {
    showToast("Connecting...", false);
    if (passwordBox) lv_textarea_set_text(passwordBox, "");
    if (userBox) lv_textarea_set_text(userBox, "");
    if (anonBox) lv_textarea_set_text(anonBox, "");
    hideKeyboard();
  } else {
    showToast("Connect failed", true);
  }
}

void onNetwork(lv_event_t *event) {
  const char *ssidArg = static_cast<char *>(lv_event_get_user_data(event));
  if (!ssidArg || !ssidArg[0]) return;
  pendingSsid = ssidArg;
  addNetworkMode = false;
  pendingHidden = false;
  pendingEnterprise = false;
  pendingAuth = 0xFF;
  advancedOpen = false;
  for (int i = 0; i < state.networkCount; i++) {
    if (state.networks[i].ssid == pendingSsid) {
      pendingAuth = state.networks[i].authmode;
      pendingEnterprise = state.networks[i].enterprise ||
                          isEnterpriseAuth(state.networks[i].authmode);
      break;
    }
  }
  if (ssidLabel) lv_label_set_text_fmt(ssidLabel, "SSID: %s", pendingSsid.c_str());
  if (passwordBox) lv_textarea_set_text(passwordBox, "");
  if (userBox) lv_textarea_set_text(userBox, "");
  if (anonBox) lv_textarea_set_text(anonBox, "");
  syncJoinForm();
  if (pendingEnterprise && userBox) showKeyboard(userBox);
  else if (pendingAuth != 0 && passwordBox) showKeyboard(passwordBox);
}

void onDspScan(lv_event_t *) {
  showToast("Scanning display Wi-Fi...", false);
  if (!displayDspScanWifi()) {
    dsp = displayRadioSnapshot();
    showRadioError(dsp.lastError, "Display scan failed");
  }
}

void onDspDisconnect(lv_event_t *) { displayDspDisconnectWifi(); }

void onDspConnect(lv_event_t *) {
  if (dspPendingSsid.isEmpty() || !dspPasswordBox) return;
  const char *password = lv_textarea_get_text(dspPasswordBox);
  if (displayDspConnectWifi(dspPendingSsid, password ? password : "")) {
    showToast("Connecting display Wi-Fi...", false);
    lv_textarea_set_text(dspPasswordBox, "");
    hideKeyboard();
  } else {
    dsp = displayRadioSnapshot();
    showRadioError(dsp.lastError, "Display connect failed");
  }
}

void onDspNetwork(lv_event_t *event) {
  const char *dspSsidArg = static_cast<char *>(lv_event_get_user_data(event));
  if (!dspSsidArg || !dspSsidArg[0]) return;
  dspPendingSsid = dspSsidArg;
  bool ent = false;
  for (int i = 0; i < dsp.networkCount; i++) {
    if (dsp.networks[i].ssid == dspPendingSsid) {
      ent = dsp.networks[i].enterprise;
      break;
    }
  }
  if (ent) {
    showToast("Display Wi-Fi is open/password only. Use the S3 Radio tab for enterprise.", true);
    return;
  }
  if (dspSsidLabel)
    lv_label_set_text_fmt(dspSsidLabel, "SSID: %s", dspPendingSsid.c_str());
  if (dspPasswordBox) lv_textarea_set_text(dspPasswordBox, "");
  showKeyboard(dspPasswordBox);
}

void fillNetworkList(lv_obj_t *list, const FidokeyNetwork *networks, int count,
                     bool controllerOnline, lv_event_cb_t cb, String *saved,
                     int savedMax) {
  if (!list) return;
  lv_obj_clean(list);
  if (count <= 0) {
    makeWrapped(list,
                controllerOnline ? "No networks yet — tap Scan" : "Controller offline",
                &lv_font_montserrat_12, kMuted);
    return;
  }
  for (int i = 0; i < count && i < savedMax; i++) {
    saved[i] = networks[i].ssid;
    char line[96];
    snprintf(line, sizeof(line), "%s  %ddBm%s", saved[i].c_str(), networks[i].rssi,
             securitySuffix(&networks[i]));
    lv_obj_t *btn = lv_btn_create(list);
    lv_obj_set_width(btn, LV_PCT(100));
    lv_obj_set_height(btn, LV_SIZE_CONTENT);
    lv_obj_set_style_radius(btn, 4, 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_pad_all(btn, 6, 0);
    lv_obj_set_style_bg_color(btn, lv_color_hex(0x1E293B), 0);
    lv_obj_t *label = makeLabel(btn, line, &lv_font_montserrat_12, kText);
    lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
    lv_obj_set_width(label, LV_PCT(100));
    lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, const_cast<char *>(saved[i].c_str()));
  }
}

void fillDspNetworkList() {
  if (!dspScanList) return;
  lv_obj_clean(dspScanList);
  static String saved[8];
  if (dsp.networkCount <= 0) {
    makeWrapped(dspScanList,
                dsp.wifiEnabled ? "No networks yet — tap Scan" : "Turn display Wi-Fi on, then Scan",
                &lv_font_montserrat_12, kMuted);
    return;
  }
  for (int i = 0; i < dsp.networkCount && i < 8; i++) {
    saved[i] = dsp.networks[i].ssid;
    char line[96];
    const char *sfx = (dsp.networks[i].enterprise ? "  ent"
                      : (dsp.networks[i].secure ? "  lock" : ""));
    snprintf(line, sizeof(line), "%s  %ddBm%s", saved[i].c_str(), dsp.networks[i].rssi, sfx);
    lv_obj_t *btn = lv_btn_create(dspScanList);
    lv_obj_set_width(btn, LV_PCT(100));
    lv_obj_set_height(btn, LV_SIZE_CONTENT);
    lv_obj_set_style_radius(btn, 4, 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_pad_all(btn, 6, 0);
    lv_obj_set_style_bg_color(btn, lv_color_hex(0x1E293B), 0);
    lv_obj_t *label = makeLabel(btn, line, &lv_font_montserrat_12, kText);
    lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
    lv_obj_set_width(label, LV_PCT(100));
    lv_obj_add_event_cb(btn, onDspNetwork, LV_EVENT_CLICKED,
                        const_cast<char *>(saved[i].c_str()));
  }
}

void refreshNetworks() {
  static String saved[5];
  fillNetworkList(scanList, state.networks.data(), state.networkCount, state.connected,
                  onNetwork, saved, 5);
}

void fillSavedWifiList() {
  if (!savedWifiList) return;
  lv_obj_clean(savedWifiList);
  static String wifiSaved[5];
  if (!state.connected) {
    makeWrapped(savedWifiList, "Controller offline", &lv_font_montserrat_12, kMuted);
    return;
  }
  if (state.savedWifiCount <= 0) {
    makeWrapped(savedWifiList, "No saved networks — add one below", &lv_font_montserrat_12, kMuted);
    return;
  }
  for (int i = 0; i < state.savedWifiCount && i < 5; i++) {
    wifiSaved[i] = state.savedWifi[i].ssid;
    const char *kind = state.savedWifi[i].enterprise ? "Enterprise" : "Saved";
    char line[96];
    snprintf(line, sizeof(line), "%s  %s", wifiSaved[i].c_str(), kind);
    lv_obj_t *row = makeRow(savedWifiList);
    lv_obj_t *label = makeLabel(row, line, &lv_font_montserrat_12, kText);
    lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
    lv_obj_set_flex_grow(label, 1);
    lv_obj_set_width(label, 0);
    if (state.savedWifi[i].connected) {
      makeWrapped(row, "Connected", &lv_font_montserrat_12, kOk);
    } else {
      makeAction(row, "Join", 70, kAccent, onSelectSavedWifi,
                 const_cast<char *>(wifiSaved[i].c_str()));
    }
    makeAction(row, "Forget", 80, kWarn, onForgetWifi,
               const_cast<char *>(wifiSaved[i].c_str()));
  }
}

void fillBleLists() {
  static String scanSaved[12];
  static String bondSaved[8];
  if (bleScanList) {
    lv_obj_clean(bleScanList);
    if (!state.connected) {
      makeWrapped(bleScanList, "Controller offline", &lv_font_montserrat_12, kMuted);
    } else if (!state.bleEnabled) {
      makeWrapped(bleScanList, "Turn S3 Bluetooth on, then Scan Bluetooth",
                  &lv_font_montserrat_12, kMuted);
    } else if (state.bleScanning && state.bleDeviceCount == 0) {
      makeWrapped(bleScanList, "Scanning for Bluetooth devices...",
                  &lv_font_montserrat_12, kMuted);
    } else if (state.bleDeviceCount <= 0) {
      makeWrapped(bleScanList, "No devices yet — tap Scan Bluetooth",
                  &lv_font_montserrat_12, kMuted);
    } else {
      for (int i = 0; i < state.bleDeviceCount && i < 12; i++) {
        scanSaved[i] = state.bleDevices[i].addr;
        const char *name = state.bleDevices[i].name.c_str();
        if (!name[0]) name = "(no name)";
        char line[96];
        snprintf(line, sizeof(line), "%s  %ddBm  %s", name, state.bleDevices[i].rssi,
                 scanSaved[i].c_str());
        lv_obj_t *btn = lv_btn_create(bleScanList);
        lv_obj_set_width(btn, LV_PCT(100));
        lv_obj_set_height(btn, LV_SIZE_CONTENT);
        lv_obj_set_style_radius(btn, 4, 0);
        lv_obj_set_style_shadow_width(btn, 0, 0);
        lv_obj_set_style_pad_all(btn, 6, 0);
        lv_obj_set_style_bg_color(btn, lv_color_hex(0x1E293B), 0);
        lv_obj_t *label = makeLabel(btn, line, &lv_font_montserrat_12, kText);
        lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
        lv_obj_set_width(label, LV_PCT(100));
        lv_obj_add_event_cb(btn, onBleDevice, LV_EVENT_CLICKED,
                            const_cast<char *>(scanSaved[i].c_str()));
      }
    }
  }
  if (bleBondList) {
    lv_obj_clean(bleBondList);
    if (state.bleBondCount <= 0) {
      makeWrapped(bleBondList, "No paired devices", &lv_font_montserrat_12, kMuted);
    } else {
      for (int i = 0; i < state.bleBondCount && i < 8; i++) {
        bondSaved[i] = state.bleBonds[i].addr;
        const char *name = state.bleBonds[i].name.c_str();
        if (!name[0]) name = bondSaved[i].c_str();
        char line[96];
        snprintf(line, sizeof(line), "%s  %s", name, bondSaved[i].c_str());
        lv_obj_t *row = makeRow(bleBondList);
        lv_obj_t *label = makeLabel(row, line, &lv_font_montserrat_12, kText);
        lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
        lv_obj_set_flex_grow(label, 1);
        lv_obj_set_width(label, 0);
        if (state.bleBonds[i].connected) {
          makeWrapped(row, "Connected", &lv_font_montserrat_12, kOk);
        } else {
          makeAction(row, "Connect", 90, kAccent, onBleDevice,
                     const_cast<char *>(bondSaved[i].c_str()));
        }
        makeAction(row, "Forget", 90, kWarn, onForgetBle,
                   const_cast<char *>(bondSaved[i].c_str()));
      }
    }
  }
}

void updateFidoRequestOverlay() {
  if (!fidoOverlay) return;
  const bool show = state.pending && state.nonce != 0;
  if (!show) {
    if (!lv_obj_has_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN)) {
      dismissFidoRequestOverlay();
      layoutKbToggle();
    }
    return;
  }
  if (fidoTitle) lv_label_set_text(fidoTitle, "FIDO request");
  if (fidoDetail) {
    const char *text = state.pendingText.length()
                           ? state.pendingText.c_str()
                           : "Confirm this request on the authenticator.";
    lv_label_set_text(fidoDetail, text);
  }
  const bool wasHidden = lv_obj_has_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN);
  if (wasHidden) {
    Serial.printf("[FIDO] request popup nonce=%lu\n", (unsigned long)state.nonce);
    disarmKeyboard();
  }
  lv_obj_add_flag(fidoOverlay, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(fidoOverlay);
  layoutKbToggle();
}

void setSwitchEnabled(lv_obj_t *sw, bool enabled) {
  if (!sw) return;
  const bool disabled = lv_obj_has_state(sw, LV_STATE_DISABLED);
  if (enabled && disabled) lv_obj_clear_state(sw, LV_STATE_DISABLED);
  else if (!enabled && !disabled) lv_obj_add_state(sw, LV_STATE_DISABLED);
}

void syncRadioSwitches() {
  radioSyncing = true;
  const bool s3WifiUsable = state.connected && state.netReported;
  const bool s3BleUsable = state.connected && state.bleReported;
  setSwitchEnabled(swS3Wifi, s3WifiUsable);
  setSwitchEnabled(swShadeWifi, s3WifiUsable);
  setSwitchEnabled(swS3Sta, s3WifiUsable);
  setSwitchEnabled(swS3Ble, s3BleUsable);
  setSwitchEnabled(swShadeBle, s3BleUsable);
  if (!s3WifiAwaiting) {
    setSwitch(swS3Wifi, state.connected && state.ap);
    setSwitch(swShadeWifi, state.connected && state.ap);
  }
  if (!s3StaAwaiting) {
    setSwitch(swS3Sta, state.connected && state.staEnabled);
  }
  if (!s3BleAwaiting) {
    setSwitch(swS3Ble, state.connected && state.bleEnabled);
    setSwitch(swShadeBle, state.connected && state.bleEnabled);
  }
  setSwitch(swDspWifi, dsp.wifiEnabled);
  setSwitch(swDspBle, dsp.bleEnabled);
  setSwitch(swDspAp, dsp.apEnabled);
  setSwitch(swShadeDspWifi, dsp.wifiEnabled);
  setSwitch(swShadeDspBle, dsp.bleEnabled);
  radioSyncing = false;
}

enum class LinkLight { Off, Wait, Up };

lv_color_t linkColor(LinkLight light) {
  if (light == LinkLight::Up) return kOk;
  if (light == LinkLight::Wait) return kWarn;
  return kMuted;
}

LinkLight bestLight(LinkLight a, LinkLight b) {
  if (a == LinkLight::Up || b == LinkLight::Up) return LinkLight::Up;
  if (a == LinkLight::Wait || b == LinkLight::Wait) return LinkLight::Wait;
  return LinkLight::Off;
}

LinkLight s3WifiLight() {
  if (!state.connected) return LinkLight::Off;
  if (state.station) return LinkLight::Up;
  if (state.ap || state.staOn) return LinkLight::Wait;
  return LinkLight::Off;
}

LinkLight dspWifiLight() {
  if (!dsp.wifiEnabled) return LinkLight::Off;
  if (dsp.wifiConnected) return LinkLight::Up;
  return LinkLight::Wait;
}

LinkLight s3BleLight() {
  if (!state.connected || !state.bleEnabled) return LinkLight::Off;
  if (state.ble) return LinkLight::Up;
  return LinkLight::Wait;
}

LinkLight dspBleLight() {
  if (!dsp.bleEnabled) return LinkLight::Off;
  if (dsp.bleConnected) return LinkLight::Up;
  return LinkLight::Wait;
}

void setBadgeLight(lv_obj_t *badge, const char *text, LinkLight light) {
  if (!badge) return;
  lv_label_set_text(badge, light == LinkLight::Off ? "" : text);
  lv_obj_set_style_text_color(badge, linkColor(light), 0);
}

bool isEnterpriseAuth(uint8_t auth) {
  return auth == 5 || auth == 11 || auth == 16 || auth == 17 || auth == 18;
}

const char *securitySuffix(const FidokeyNetwork *net) {
  if (!net) return "";
  if (net->enterprise || isEnterpriseAuth(net->authmode)) return "  ent";
  if (net->secure) return "  lock";
  return "";
}

void setFormVisible(lv_obj_t *obj, bool vis) {
  if (!obj) return;
  if (vis) lv_obj_clear_flag(obj, LV_OBJ_FLAG_HIDDEN);
  else lv_obj_add_flag(obj, LV_OBJ_FLAG_HIDDEN);
}

void syncJoinForm() {
  setFormVisible(userRow, pendingEnterprise);
  setFormVisible(advancedBtn, pendingEnterprise || addNetworkMode);
  setFormVisible(advancedBox, advancedOpen && pendingEnterprise);
  setFormVisible(ssidBox, addNetworkMode);
  setFormVisible(securityDropdown, addNetworkMode);
  setFormVisible(hiddenRow, addNetworkMode);
  if (passwordBox) {
    lv_textarea_set_placeholder_text(passwordBox,
        pendingEnterprise ? "EAP password" : (pendingAuth == 0 ? "Open (leave empty)" : "Password"));
  }
}

lv_obj_t *makeStatusCard(lv_obj_t *parent, const char *title) {
  lv_obj_t *c = lv_obj_create(parent);
  lv_obj_set_flex_grow(c, 1);
  lv_obj_set_height(c, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(c, kCard, 0);
  lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(c, 0, 0);
  lv_obj_set_style_radius(c, 4, 0);
  lv_obj_set_style_shadow_width(c, 0, 0);
  lv_obj_set_style_pad_all(c, 8, 0);
  lv_obj_set_style_pad_row(c, 4, 0);
  lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(c, LV_OBJ_FLAG_SCROLLABLE);
  makeWrapped(c, title, &lv_font_montserrat_12, kMuted);
  return makeWrapped(c, "--", &lv_font_montserrat_14, kMuted);
}

void setStatusValue(lv_obj_t *lbl, const char *text, lv_color_t color) {
  if (!lbl || !text) return;
  if (strcmp(lv_label_get_text(lbl), text) != 0) lv_label_set_text(lbl, text);
  lv_obj_set_style_text_color(lbl, color, 0);
}

int64_t liveUnixTime() {
  if (state.unixTime <= 0) return 0;
  if (!state.lastStatusMs) return state.unixTime;
  return state.unixTime + static_cast<int64_t>((millis() - state.lastStatusMs) / 1000u);
}

void formatClock(char *buf, size_t buflen) {
  const int64_t unix = liveUnixTime();
  if (unix <= 0) {
    snprintf(buf, buflen, "No time");
    return;
  }
  const uint32_t minuteOfDay =
      (static_cast<uint32_t>(unix + 19800LL) / 60u) % 1440u;
  const uint32_t hour24 = minuteOfDay / 60u;
  const uint32_t minute = minuteOfDay % 60u;
  const uint32_t hour12 = (hour24 % 12u) == 0 ? 12u : (hour24 % 12u);
  snprintf(buf, buflen, "%u:%02u %s", hour12, minute, hour24 >= 12u ? "PM" : "AM");
}

// Code text for display: blank unless the link is up and the code is still
// inside its validity window (TOTP codes expire client-side as well).
const char *otpShown(const FidokeyAccount &a) {
  if (!state.connected || a.otp.isEmpty()) return "------";
  if (a.kind != "hotp") {
    const int64_t unix = liveUnixTime();
    if (unix <= 0) return "------";
    if (a.otpExpireUnix > 0 && unix > a.otpExpireUnix + 1) return "------";
  }
  return a.otp.c_str();
}

// Seconds left in the current window, or -1 when unknown.
int otpRemain(const FidokeyAccount &a) {
  const int64_t unix = liveUnixTime();
  if (!state.connected || unix <= 0 || a.kind == "hotp") return -1;
  const int period = a.period > 0 ? a.period : 30;
  return period - static_cast<int>(unix % period);
}

void refreshHomeStatus() {
  if (page != Page::Home) return;
  if (homeUsbValue) {
    if (!state.connected) setStatusValue(homeUsbValue, "Unknown", kMuted);
    else setStatusValue(homeUsbValue, state.usb ? "Ready" : "Off", state.usb ? kOk : kMuted);
  }
  if (homeS3Value)
    setStatusValue(homeS3Value, state.connected ? "Online" : "Offline",
                   state.connected ? kOk : kMuted);
  if (homeWifiValue) {
    const LinkLight light = s3WifiLight();
    if (!state.connected) setStatusValue(homeWifiValue, "Unknown", kMuted);
    else if (!state.netReported) setStatusValue(homeWifiValue, "Not detected", kMuted);
    else if (light == LinkLight::Up)
      setStatusValue(homeWifiValue, state.ap ? "AP+STA" : "STA", kOk);
    else if (light == LinkLight::Wait)
      setStatusValue(homeWifiValue, state.ap ? "AP" : "Connecting", kWarn);
    else setStatusValue(homeWifiValue, "Off", kMuted);
  }
  if (homeBleValue) {
    const LinkLight light = s3BleLight();
    if (!state.connected) setStatusValue(homeBleValue, "Unknown", kMuted);
    else if (!state.bleReported) setStatusValue(homeBleValue, "Not detected", kMuted);
    else if (light == LinkLight::Up)
      setStatusValue(homeBleValue, state.bleCount >= 2 ? "Linked (2)" : "Linked", kOk);
    else if (light == LinkLight::Wait)
      setStatusValue(homeBleValue,
                     state.bleScanning ? "Scanning" : (state.bleAdv ? "Advertising" : "On"),
                     kWarn);
    else setStatusValue(homeBleValue, "Off", kMuted);
  }
  if (homeClockValue) {
    char clock[16];
    formatClock(clock, sizeof(clock));
    const bool known = state.connected && liveUnixTime() > 0;
    const char *none = !state.connected ? "Unknown"
                       : (state.rtcReported && !state.rtc && !(state.sntpReported && state.sntp))
                             ? "No RTC / time"
                             : "No time";
    setStatusValue(homeClockValue, known ? clock : none,
                   !state.connected ? kMuted : (known ? (state.rtcGood || state.sntp ? kOk : kWarn) : kWarn));
  }
  if (homeSeValue) {
    lv_obj_t *card = lv_obj_get_parent(homeSeValue);
    const bool show = state.connected && state.ateccReported;
    if (card) setFormVisible(card, show);
    if (show) {
      if (!state.ateccPresent) setStatusValue(homeSeValue, "Not detected", kMuted);
      else setStatusValue(homeSeValue, state.ateccLocked ? "Locked" : "Unlocked",
                          state.ateccLocked ? kOk : kWarn);
    }
  }
  if (homeInfoLine) {
    char line[32];
    if (state.connected) snprintf(line, sizeof(line), "OTP %d", state.otpCount);
    else snprintf(line, sizeof(line), "OTP --");
    if (strcmp(lv_label_get_text(homeInfoLine), line) != 0)
      lv_label_set_text(homeInfoLine, line);
  }
}

void renderHome() {
  lv_obj_t *row1 = makeRow(pageHost);
  homeUsbValue = makeStatusCard(row1, "USB");
  homeS3Value = makeStatusCard(row1, "S3");
  homeClockValue = makeStatusCard(row1, "Clock");
  lv_obj_t *row2 = makeRow(pageHost);
  homeWifiValue = makeStatusCard(row2, "S3 Wi-Fi");
  homeBleValue = makeStatusCard(row2, "S3 BLE");
  homeSeValue = makeStatusCard(row2, "Secure element");

  lv_obj_t *info = makeCard(pageHost);
  homeInfoLine = makeWrapped(info, "OTP 0", &lv_font_montserrat_14, kText);
  refreshHomeStatus();

  lv_obj_t *net = makeCard(pageHost);
  makeWrapped(net, "S3 network", &lv_font_montserrat_16, kAccent);
  homeS3StaLine = makeWrapped(net, "", &lv_font_montserrat_12, kText);
  homeS3ApLine = makeWrapped(net, "", &lv_font_montserrat_12, kText);
  makeWrapped(net, "Display network", &lv_font_montserrat_16, kAccent);
  homeDspNetLine = makeWrapped(net, "", &lv_font_montserrat_12, kText);
  homeDspApLine = makeWrapped(net, "", &lv_font_montserrat_12, kText);
  refreshNetworkDetails();
}

void renderRadio() {
  lv_obj_t *radios = makeCard(pageHost);
  makeWrapped(radios, "Controller radios (board 1)", &lv_font_montserrat_16, kAccent);
  lv_obj_t *wRow = makeRow(radios);
  makeWrapped(wRow, "S3 SoftAP  1", &lv_font_montserrat_14, kText);
  swS3Wifi = lv_switch_create(wRow);
  radioSyncing = true;
  setSwitch(swS3Wifi, state.connected && state.ap);
  radioSyncing = false;
  lv_obj_add_event_cb(swS3Wifi, onWifiToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *sRow = makeRow(radios);
  makeWrapped(sRow, "S3 Station Wi-Fi  1", &lv_font_montserrat_14, kText);
  swS3Sta = lv_switch_create(sRow);
  radioSyncing = true;
  setSwitch(swS3Sta, state.connected && state.staEnabled);
  radioSyncing = false;
  lv_obj_add_event_cb(swS3Sta, onStaToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *bRow = makeRow(radios);
  makeWrapped(bRow, "S3 Bluetooth  1", &lv_font_montserrat_14, kText);
  swS3Ble = lv_switch_create(bRow);
  radioSyncing = true;
  setSwitch(swS3Ble, state.connected && state.bleEnabled);
  radioSyncing = false;
  lv_obj_add_event_cb(swS3Ble, onBleToggle, LV_EVENT_VALUE_CHANGED, nullptr);

  lv_obj_t *details = makeCard(pageHost);
  makeWrapped(details, "S3 network details", &lv_font_montserrat_16, kAccent);
  radioStaLine = makeWrapped(details, "", &lv_font_montserrat_12, kText);
  radioApLine = makeWrapped(details, "", &lv_font_montserrat_12, kText);

  lv_obj_t *apPass = makeCard(pageHost);
  makeWrapped(apPass, "S3 SoftAP password", &lv_font_montserrat_16, kAccent);
  makeWrapped(apPass, "Set a new 8–64 character password. It is saved on the S3 and applied immediately.",
              &lv_font_montserrat_12, kMuted);
  s3ApPassBox = makePasswordBox(apPass, "New SoftAP password");
  s3ApPassConfirm = makePasswordBox(apPass, "Confirm password");
  makeAction(apPass, "Apply password", 180, kOk, onS3ApPassApply, nullptr);

  refreshNetworkDetails();

  lv_obj_t *savedCard = makeCard(pageHost);
  makeWrapped(savedCard, "Saved Wi-Fi", &lv_font_montserrat_16, kAccent);
  makeWrapped(savedCard, "The S3 auto-connects to the strongest saved network in range.",
              &lv_font_montserrat_12, kMuted);
  savedWifiList = lv_obj_create(savedCard);
  lv_obj_set_width(savedWifiList, LV_PCT(100));
  lv_obj_set_height(savedWifiList, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(savedWifiList, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(savedWifiList, 0, 0);
  lv_obj_set_style_pad_all(savedWifiList, 0, 0);
  lv_obj_set_style_pad_row(savedWifiList, 4, 0);
  lv_obj_set_flex_flow(savedWifiList, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(savedWifiList, LV_OBJ_FLAG_SCROLLABLE);
  fillSavedWifiList();

  lv_obj_t *actions = makeRow(pageHost);
  makeAction(actions, "Scan", 80, kAccent, onScan, nullptr);
  makeAction(actions, "Refresh", 90, kAccent, onRefresh, nullptr);
  makeAction(actions, "Disconnect", 110, kWarn, onDisconnect, nullptr);
  makeAction(actions, "Reconnect", 110, kAccent, onReconnect, nullptr);

  lv_obj_t *listCard = makeCard(pageHost);
  makeWrapped(listCard, "S3 networks", &lv_font_montserrat_16, kAccent);
  scanList = lv_obj_create(listCard);
  lv_obj_set_width(scanList, LV_PCT(100));
  lv_obj_set_height(scanList, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(scanList, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(scanList, 0, 0);
  lv_obj_set_style_pad_all(scanList, 0, 0);
  lv_obj_set_style_pad_row(scanList, 4, 0);
  lv_obj_set_flex_flow(scanList, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(scanList, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *form = makeCard(pageHost);
  makeAction(form, "Add network", 140, kAccent, onAddNetwork, nullptr);
  ssidLabel = makeWrapped(form, "SSID: (tap a network)", &lv_font_montserrat_12, kMuted);
  ssidBox = lv_textarea_create(form);
  lv_obj_set_width(ssidBox, LV_PCT(100));
  lv_obj_set_height(ssidBox, 36);
  lv_textarea_set_one_line(ssidBox, true);
  lv_textarea_set_max_length(ssidBox, 32);
  lv_textarea_set_placeholder_text(ssidBox, "SSID");
  attachTextInput(ssidBox);
  lv_obj_add_flag(ssidBox, LV_OBJ_FLAG_HIDDEN);

  securityDropdown = lv_dropdown_create(form);
  lv_obj_set_width(securityDropdown, LV_PCT(100));
  lv_dropdown_set_options(securityDropdown,
                          "Password (WPA/WPA2/WPA3)\nOpen\nEnterprise (802.1X)\nWEP");
  lv_obj_add_event_cb(securityDropdown, onSecurityChanged, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_add_flag(securityDropdown, LV_OBJ_FLAG_HIDDEN);

  hiddenRow = makeRow(form);
  makeWrapped(hiddenRow, "Hidden SSID", &lv_font_montserrat_12, kText);
  hiddenSwitch = lv_switch_create(hiddenRow);
  lv_obj_add_flag(hiddenRow, LV_OBJ_FLAG_HIDDEN);

  userRow = lv_obj_create(form);
  lv_obj_set_width(userRow, LV_PCT(100));
  lv_obj_set_height(userRow, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(userRow, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(userRow, 0, 0);
  lv_obj_set_style_pad_all(userRow, 0, 0);
  lv_obj_set_flex_flow(userRow, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(userRow, LV_OBJ_FLAG_SCROLLABLE);
  userBox = lv_textarea_create(userRow);
  lv_obj_set_width(userBox, LV_PCT(100));
  lv_obj_set_height(userBox, 36);
  lv_textarea_set_one_line(userBox, true);
  lv_textarea_set_max_length(userBox, 64);
  lv_textarea_set_placeholder_text(userBox, "Username");
  attachTextInput(userBox);
  lv_obj_add_flag(userRow, LV_OBJ_FLAG_HIDDEN);

  lv_obj_t *joinRow = makeRow(form);
  passwordBox = lv_textarea_create(joinRow);
  lv_obj_set_flex_grow(passwordBox, 1);
  lv_obj_set_height(passwordBox, 36);
  lv_textarea_set_password_mode(passwordBox, true);
  lv_textarea_set_one_line(passwordBox, true);
  lv_textarea_set_max_length(passwordBox, 64);
  lv_textarea_set_placeholder_text(passwordBox, "Password");
  attachTextInput(passwordBox);
  makeAction(joinRow, "Join", 80, kOk, onConnect, nullptr);

  advancedBtn = makeAction(form, "Advanced", 120, kAccent, onAdvanced, nullptr);
  lv_obj_add_flag(advancedBtn, LV_OBJ_FLAG_HIDDEN);

  advancedBox = lv_obj_create(form);
  lv_obj_set_width(advancedBox, LV_PCT(100));
  lv_obj_set_height(advancedBox, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(advancedBox, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(advancedBox, 0, 0);
  lv_obj_set_style_pad_all(advancedBox, 0, 0);
  lv_obj_set_style_pad_row(advancedBox, 6, 0);
  lv_obj_set_flex_flow(advancedBox, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(advancedBox, LV_OBJ_FLAG_SCROLLABLE);
  makeWrapped(advancedBox, "EAP method", &lv_font_montserrat_12, kMuted);
  eapDropdown = lv_dropdown_create(advancedBox);
  lv_obj_set_width(eapDropdown, LV_PCT(100));
  lv_dropdown_set_options(eapDropdown, "PEAP\nTTLS");
  makeWrapped(advancedBox, "Phase 2", &lv_font_montserrat_12, kMuted);
  phase2Dropdown = lv_dropdown_create(advancedBox);
  lv_obj_set_width(phase2Dropdown, LV_PCT(100));
  lv_dropdown_set_options(phase2Dropdown, "MSCHAPv2\nPAP");
  anonBox = lv_textarea_create(advancedBox);
  lv_obj_set_width(anonBox, LV_PCT(100));
  lv_obj_set_height(anonBox, 36);
  lv_textarea_set_one_line(anonBox, true);
  lv_textarea_set_max_length(anonBox, 64);
  lv_textarea_set_placeholder_text(anonBox, "Anonymous identity (optional)");
  attachTextInput(anonBox);
  lv_obj_add_flag(advancedBox, LV_OBJ_FLAG_HIDDEN);

  if (keyboard) lv_keyboard_set_textarea(keyboard, passwordBox);
  syncJoinForm();
  refreshNetworks();

  lv_obj_t *bleActions = makeRow(pageHost);
  makeAction(bleActions, "Scan Bluetooth", 160, kAccent, onScanBle, nullptr);
  if (state.bleCount > 0)
    makeAction(bleActions, "Disconnect", 120, kWarn, [](lv_event_t *) {
      if (displayDisconnectBle("")) showToast("Disconnecting Bluetooth...", false);
    }, nullptr);

  lv_obj_t *bleCard = makeCard(pageHost);
  makeWrapped(bleCard, "Nearby Bluetooth devices", &lv_font_montserrat_16, kAccent);
  bleScanList = lv_obj_create(bleCard);
  lv_obj_set_width(bleScanList, LV_PCT(100));
  lv_obj_set_height(bleScanList, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(bleScanList, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(bleScanList, 0, 0);
  lv_obj_set_style_pad_all(bleScanList, 0, 0);
  lv_obj_set_style_pad_row(bleScanList, 4, 0);
  lv_obj_set_flex_flow(bleScanList, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(bleScanList, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *bondCard = makeCard(pageHost);
  makeWrapped(bondCard, "Paired devices", &lv_font_montserrat_16, kAccent);
  bleBondList = lv_obj_create(bondCard);
  lv_obj_set_width(bleBondList, LV_PCT(100));
  lv_obj_set_height(bleBondList, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(bleBondList, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(bleBondList, 0, 0);
  lv_obj_set_style_pad_all(bleBondList, 0, 0);
  lv_obj_set_style_pad_row(bleBondList, 4, 0);
  lv_obj_set_flex_flow(bleBondList, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(bleBondList, LV_OBJ_FLAG_SCROLLABLE);
  fillBleLists();
}

void renderRadioDsp() {
  lv_obj_t *radios = makeCard(pageHost);
  makeWrapped(radios, "Display radios (board 2)", &lv_font_montserrat_16, kAccent);
  makeWrapped(radios, "These stacks run on the display board. Default off, started only when you toggle them on.",
              &lv_font_montserrat_12, kMuted);
  lv_obj_t *wRow = makeRow(radios);
  makeWrapped(wRow, "DSP Wi-Fi STA  2", &lv_font_montserrat_14, kText);
  swDspWifi = lv_switch_create(wRow);
  radioSyncing = true;
  setSwitch(swDspWifi, dsp.wifiEnabled);
  radioSyncing = false;
  lv_obj_add_event_cb(swDspWifi, onDspWifiToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *apRow = makeRow(radios);
  makeWrapped(apRow, "DSP SoftAP  2", &lv_font_montserrat_14, kText);
  swDspAp = lv_switch_create(apRow);
  radioSyncing = true;
  setSwitch(swDspAp, dsp.apEnabled);
  radioSyncing = false;
  lv_obj_add_event_cb(swDspAp, onDspApToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *bRow = makeRow(radios);
  makeWrapped(bRow, "DSP Bluetooth  2", &lv_font_montserrat_14, kText);
  swDspBle = lv_switch_create(bRow);
  radioSyncing = true;
  setSwitch(swDspBle, dsp.bleEnabled);
  radioSyncing = false;
  lv_obj_add_event_cb(swDspBle, onDspBleToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  dspStatusLabel = makeWrapped(radios, dsp.status.c_str(), &lv_font_montserrat_12, kText);
  dspNetLine = makeWrapped(radios, "", &lv_font_montserrat_12, kText);
  dspApLine = makeWrapped(radios, "", &lv_font_montserrat_12, kText);

  lv_obj_t *apPass = makeCard(pageHost);
  makeWrapped(apPass, "Display SoftAP password", &lv_font_montserrat_16, kAccent);
  makeWrapped(apPass, "Set a new 8–64 character password, then turn SoftAP on. Password is stored on the display only.",
              &lv_font_montserrat_12, kMuted);
  dspApPassBox = makePasswordBox(apPass, "New SoftAP password");
  dspApPassConfirm = makePasswordBox(apPass, "Confirm password");
  makeAction(apPass, "Apply password", 180, kOk, onDspApPassApply, nullptr);
  refreshNetworkDetails();
  if (dsp.lowHeap || dsp.exclusive) {
    makeWrapped(radios,
                dsp.exclusive
                    ? "Low heap: display Wi-Fi and Bluetooth may be mutually exclusive."
                    : "Heap is getting low. Turn a radio off if the UI stutters.",
                &lv_font_montserrat_12, kWarn);
  }

  lv_obj_t *actions = makeRow(pageHost);
  makeAction(actions, "Scan", 100, kAccent, onDspScan, nullptr);
  makeAction(actions, "Disconnect", 140, kWarn, onDspDisconnect, nullptr);

  lv_obj_t *listCard = makeCard(pageHost);
  makeWrapped(listCard, "Display networks", &lv_font_montserrat_16, kAccent);
  dspScanList = lv_obj_create(listCard);
  lv_obj_set_width(dspScanList, LV_PCT(100));
  lv_obj_set_height(dspScanList, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(dspScanList, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(dspScanList, 0, 0);
  lv_obj_set_style_pad_all(dspScanList, 0, 0);
  lv_obj_set_style_pad_row(dspScanList, 4, 0);
  lv_obj_set_flex_flow(dspScanList, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(dspScanList, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *form = makeCard(pageHost);
  dspSsidLabel = makeWrapped(form, "SSID: (tap a network)", &lv_font_montserrat_12, kMuted);
  lv_obj_t *joinRow = makeRow(form);
  dspPasswordBox = lv_textarea_create(joinRow);
  lv_obj_set_flex_grow(dspPasswordBox, 1);
  lv_obj_set_height(dspPasswordBox, 36);
  lv_textarea_set_password_mode(dspPasswordBox, true);
  lv_textarea_set_one_line(dspPasswordBox, true);
  lv_textarea_set_max_length(dspPasswordBox, 64);
  lv_textarea_set_placeholder_text(dspPasswordBox, "Password");
  attachTextInput(dspPasswordBox);
  makeAction(joinRow, "Join", 80, kOk, onDspConnect, nullptr);
  fillDspNetworkList();
}

String otpHeading(const FidokeyAccount &a) {
  if (a.issuer.length() && a.account.length()) return a.issuer + " · " + a.account;
  if (a.issuer.length()) return a.issuer;
  if (a.account.length()) return a.account;
  return a.name;
}

void onTypeEnter(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_VALUE_CHANGED) return;
  const bool on = lv_obj_has_state(lv_event_get_target(event), LV_STATE_CHECKED);
  if (displaySetTypeEnter(on)) showToast(on ? "Type Enter: on" : "Type Enter: off", false);
}

const FidokeyAccount *accountByIdx(int idx) {
  for (size_t i = 0; i < state.accounts.size(); i++) {
    if (state.accounts[i].idx == idx) return &state.accounts[i];
  }
  return nullptr;
}

void hideOtpDetail() {
  otpDetailIdx = -1;
  if (otpDetailOverlay) lv_obj_add_flag(otpDetailOverlay, LV_OBJ_FLAG_HIDDEN);
}

void fillOtpDetail() {
  if (!otpDetailIssuer || !otpDetailAccount || !otpDetailMeta || !otpDetailCode) return;
  const FidokeyAccount *detail = accountByIdx(otpDetailIdx);
  if (!detail) {
    hideOtpDetail();
    return;
  }
  const char *issuer = detail->issuer.length() ? detail->issuer.c_str() : "—";
  const char *account = detail->account.length() ? detail->account.c_str()
                      : (detail->name.length() ? detail->name.c_str() : "—");
  if (strcmp(lv_label_get_text(otpDetailIssuer), issuer) != 0)
    lv_label_set_text(otpDetailIssuer, issuer);
  if (strcmp(lv_label_get_text(otpDetailAccount), account) != 0)
    lv_label_set_text(otpDetailAccount, account);
  char meta[96];
  if (detail->kind == "hotp")
    snprintf(meta, sizeof(meta), "%s · %d digits · HOTP · %s",
             detail->kind.c_str(),
             detail->digits > 0 ? detail->digits : 6,
             detail->algo.length() ? detail->algo.c_str() : "SHA1");
  else
    snprintf(meta, sizeof(meta), "%s · %d digits · %ds · %s",
             detail->kind.c_str(),
             detail->digits > 0 ? detail->digits : 6,
             detail->period > 0 ? detail->period : 30,
             detail->algo.length() ? detail->algo.c_str() : "SHA1");
  if (strcmp(lv_label_get_text(otpDetailMeta), meta) != 0)
    lv_label_set_text(otpDetailMeta, meta);
  const char *otp = otpShown(*detail);
  if (strcmp(lv_label_get_text(otpDetailCode), otp) != 0)
    lv_label_set_text(otpDetailCode, otp);
  if (otpDetailCount) {
    const int left = otpRemain(*detail);
    char cd[8];
    if (left < 0) snprintf(cd, sizeof(cd), "--");
    else snprintf(cd, sizeof(cd), "%ds", left);
    if (strcmp(lv_label_get_text(otpDetailCount), cd) != 0)
      lv_label_set_text(otpDetailCount, cd);
  }
}

void showOtpDetail(int idx, bool typeCode) {
  const uint32_t t0 = micros();
  otpDetailIdx = idx;
  if (!accountByIdx(idx) || !otpDetailOverlay) {
    hideOtpDetail();
    showToast("Account not found", true);
    return;
  }
  fillOtpDetail();
  lv_obj_clear_flag(otpDetailOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(otpDetailOverlay);
  Serial.printf("[PERF] detail-open %u us\n", (unsigned)(micros() - t0));
  if (typeCode) {
    if (displayTypeOtp(idx)) showToast("Typing code…", false);
    else showToast("Could not type (USB?)", true);
  }
}

void onOtpAccount(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_CLICKED) return;
  if (scrollGesture) return;
  const int idx = static_cast<int>(reinterpret_cast<intptr_t>(lv_event_get_user_data(event)));
  showOtpDetail(idx, true);
}

void onCloseOtpDetail(lv_event_t *) {
  hideOtpDetail();
}

void onOtpDetailScrim(lv_event_t *event) {
  if (lv_event_get_code(event) != LV_EVENT_CLICKED) return;
  if (lv_event_get_target(event) == otpDetailOverlay) hideOtpDetail();
}

void onTypeOtpDetail(lv_event_t *) {
  if (otpDetailIdx < 0) return;
  if (displayTypeOtp(otpDetailIdx)) showToast("Typing code…", false);
  else showToast("Could not type (USB?)", true);
}

void onAddAccount(lv_event_t *) {
  if (!nameBox || !secretBox) return;
  const char *name = lv_textarea_get_text(nameBox);
  const char *issuer = issuerBox ? lv_textarea_get_text(issuerBox) : "";
  const char *secret = lv_textarea_get_text(secretBox);
  const bool hotp = kindSwitch && lv_obj_has_state(kindSwitch, LV_STATE_CHECKED);
  if (displayAddTotp(name ? name : "", secret ? secret : "", hotp ? "hotp" : "totp", 6, 30, 0,
                     issuer ? issuer : "", name ? name : "")) {
    showToast("Sending account to S3...", false);
    lv_textarea_set_text(secretBox, "");
    hideKeyboard();
    displayRefresh();
  } else {
    showToast("Invalid name or secret", true);
  }
}

void onDeleteAccount(lv_event_t *event) {
  const int idx = static_cast<int>(reinterpret_cast<intptr_t>(lv_event_get_user_data(event)));
  if (confirmDeleteIdx != idx) {
    confirmDeleteIdx = idx;
    showToast("Tap delete again to confirm", false);
    return;
  }
  confirmDeleteIdx = -1;
  if (displayDeleteTotp(idx)) {
    showToast("Deleting account...", false);
    displayRefresh();
  } else {
    showToast("Delete failed", true);
  }
}

void rememberCodesNames() {
  codesNameCount = 0;
  memset(codesNames, 0, sizeof(codesNames));
  for (size_t i = 0; i < state.accounts.size() && codesNameCount < kOtpSlots; i++) {
    if (state.accounts[i].name.isEmpty() && state.accounts[i].issuer.isEmpty() &&
        state.accounts[i].account.isEmpty())
      continue;
    const String key = otpHeading(state.accounts[i]);
    strncpy(codesNames[codesNameCount], key.c_str(), 95);
    codesNameCount++;
  }
}

bool codesNamesChanged() {
  int filled = 0;
  for (size_t i = 0; i < state.accounts.size(); i++) {
    if (state.accounts[i].name.isEmpty() && state.accounts[i].issuer.isEmpty() &&
        state.accounts[i].account.isEmpty())
      continue;
    if (filled >= kOtpSlots) break;
    if (filled >= codesNameCount ||
        strncmp(codesNames[filled], otpHeading(state.accounts[i]).c_str(), 95) != 0)
      return true;
    filled++;
  }
  return filled != codesNameCount;
}

void refreshCodesLive() {
  if (page != Page::Codes) return;
  if (codesNamesChanged() || codesBuiltConnected != state.connected) {
    if (keyboardVisible() || touchActive()) return;
    rememberCodesNames();
    renderPage();
    return;
  }

  if (otpDetailIdx >= 0 && otpDetailOverlay &&
      !lv_obj_has_flag(otpDetailOverlay, LV_OBJ_FLAG_HIDDEN))
    fillOtpDetail();

  int slot = 0;
  for (size_t i = 0; i < state.accounts.size() && slot < otpShownCount; i++) {
    if (state.accounts[i].name.isEmpty() && state.accounts[i].issuer.isEmpty() &&
        state.accounts[i].account.isEmpty())
      continue;
    if (otpValueLabels[slot]) {
      const char *otp = otpShown(state.accounts[i]);
      if (strcmp(lv_label_get_text(otpValueLabels[slot]), otp) != 0)
        lv_label_set_text(otpValueLabels[slot], otp);
    }
    if (otpCountLabels[slot]) {
      char cd[8];
      const int remain = otpRemain(state.accounts[i]);
      if (remain < 0) snprintf(cd, sizeof(cd), "--");
      else snprintf(cd, sizeof(cd), "%ds", remain);
      if (strcmp(lv_label_get_text(otpCountLabels[slot]), cd) != 0)
        lv_label_set_text(otpCountLabels[slot], cd);
    }
    slot++;
  }
}

void renderCodes() {
  lv_obj_t *intro = makeCard(pageHost);
  makeWrapped(intro, "Codes are computed on the S3. The secret stays on the controller. Tap an account to type its code over USB and see full details (never the secret).",
              &lv_font_montserrat_12, kMuted);

  lv_obj_t *opt = makeCard(pageHost);
  lv_obj_t *enterRow = makeRow(opt);
  makeLabel(enterRow, "Type Enter after the code", &lv_font_montserrat_12, kText);
  enterSwitch = lv_switch_create(enterRow);
  lv_obj_set_size(enterSwitch, 44, 22);
  if (state.typeEnter) lv_obj_add_state(enterSwitch, LV_STATE_CHECKED);
  else lv_obj_clear_state(enterSwitch, LV_STATE_CHECKED);
  lv_obj_add_event_cb(enterSwitch, onTypeEnter, LV_EVENT_VALUE_CHANGED, nullptr);

  lv_obj_t *list = makeCard(pageHost);
  makeWrapped(list, "Accounts", &lv_font_montserrat_14, kAccent);
  otpShownCount = 0;
  codesBuiltConnected = state.connected;
  if (!state.connected) {
    makeWrapped(list, "S3 offline - accounts and codes unavailable.", &lv_font_montserrat_12, kDanger);
  } else if (state.otpCount == 0) {
    makeWrapped(list, "No accounts yet.", &lv_font_montserrat_12, kMuted);
  } else {
    for (size_t i = 0; i < state.accounts.size(); i++) {
      if (state.accounts[i].name.isEmpty() && state.accounts[i].issuer.isEmpty() &&
          state.accounts[i].account.isEmpty()) continue;
      if (otpShownCount >= kOtpSlots) break;
      lv_obj_t *block = lv_obj_create(list);
      lv_obj_set_width(block, LV_PCT(100));
      lv_obj_set_height(block, LV_SIZE_CONTENT);
      lv_obj_set_style_bg_opa(block, LV_OPA_TRANSP, 0);
      lv_obj_set_style_border_width(block, 0, 0);
      lv_obj_set_style_pad_all(block, 0, 0);
      lv_obj_set_style_pad_row(block, 2, 0);
      lv_obj_set_flex_flow(block, LV_FLEX_FLOW_COLUMN);
      lv_obj_clear_flag(block, LV_OBJ_FLAG_SCROLLABLE);
      lv_obj_add_flag(block, LV_OBJ_FLAG_CLICKABLE);
      lv_obj_add_event_cb(block, onOtpAccount, LV_EVENT_CLICKED,
                          reinterpret_cast<void *>(static_cast<intptr_t>(state.accounts[i].idx)));
      const String heading = otpHeading(state.accounts[i]);
      lv_obj_t *name = makeLabel(block, heading.c_str(), &lv_font_montserrat_12, kText);
      lv_label_set_long_mode(name, LV_LABEL_LONG_WRAP);
      lv_obj_set_width(name, LV_PCT(100));
      lv_obj_set_style_max_height(name, 48, 0);
      lv_obj_t *codeRow = makeRow(block);
      otpValueLabels[otpShownCount] =
          makeLabel(codeRow,
                    otpShown(state.accounts[i]),
                    &lv_font_montserrat_14, kAccent);
      lv_obj_set_flex_grow(otpValueLabels[otpShownCount], 1);
      otpCountLabels[otpShownCount] =
          makeLabel(codeRow, "--", &lv_font_montserrat_12, kMuted);
      makeAction(codeRow, "Del", 52, kDanger, onDeleteAccount,
                 reinterpret_cast<void *>(static_cast<intptr_t>(state.accounts[i].idx)));
      otpShownCount++;
    }
  }
  if (state.connected && state.otpCount > 0 && otpShownCount == 0)
    makeWrapped(list, "Loading accounts from S3...", &lv_font_montserrat_12, kMuted);
  rememberCodesNames();

  lv_obj_t *form = makeCard(pageHost);
  makeWrapped(form, "Add account", &lv_font_montserrat_14, kAccent);
  issuerBox = lv_textarea_create(form);
  lv_obj_set_width(issuerBox, LV_PCT(100));
  lv_obj_set_height(issuerBox, 36);
  lv_textarea_set_one_line(issuerBox, true);
  lv_textarea_set_max_length(issuerBox, 39);
  lv_textarea_set_placeholder_text(issuerBox, "Issuer (optional)");
  attachTextInput(issuerBox);
  nameBox = lv_textarea_create(form);
  lv_obj_set_width(nameBox, LV_PCT(100));
  lv_obj_set_height(nameBox, 36);
  lv_textarea_set_one_line(nameBox, true);
  lv_textarea_set_max_length(nameBox, 47);
  lv_textarea_set_placeholder_text(nameBox, "Account name");
  attachTextInput(nameBox);
  secretBox = lv_textarea_create(form);
  lv_obj_set_width(secretBox, LV_PCT(100));
  lv_obj_set_height(secretBox, 36);
  lv_textarea_set_one_line(secretBox, true);
  lv_textarea_set_max_length(secretBox, 64);
  lv_textarea_set_placeholder_text(secretBox, "Base32 secret");
  attachTextInput(secretBox);
  lv_obj_t *kindRow = makeRow(form);
  makeLabel(kindRow, "HOTP", &lv_font_montserrat_12, kMuted);
  kindSwitch = lv_switch_create(kindRow);
  lv_obj_set_size(kindSwitch, 44, 22);
  makeWrapped(form, "6 digits / 30 s TOTP (or HOTP if the switch is on).",
              &lv_font_montserrat_12, kMuted);
  makeAction(form, "Add", 100, kOk, onAddAccount, nullptr);
}


void clearPinBoxes() {
  if (pinOldBox) lv_textarea_set_text(pinOldBox, "");
  if (pinNewBox) lv_textarea_set_text(pinNewBox, "");
  if (pinConfirmBox) lv_textarea_set_text(pinConfirmBox, "");
}

// Reads New + Confirm. Returns false (and toasts) if they are short or differ.
bool readNewPin(String &out) {
  const char *a = pinNewBox ? lv_textarea_get_text(pinNewBox) : "";
  const char *b = pinConfirmBox ? lv_textarea_get_text(pinConfirmBox) : "";
  if (!a || strlen(a) < 12) {
    showToast("PIN must be at least 12 characters", true);
    return false;
  }
  if (!b || strcmp(a, b) != 0) {
    showToast("New PIN and confirm do not match", true);
    return false;
  }
  out = a;
  return true;
}

void onChangePin(lv_event_t *) {
  if (!pinOldBox || !pinNewBox) return;
  String newPin;
  if (!readNewPin(newPin)) return;
  const char *oldPin = lv_textarea_get_text(pinOldBox);
  String oldStr = oldPin ? oldPin : "";
  const bool sent = displayChangePin(oldStr, newPin);
  // Best-effort scrub of the Arduino String heap copies.
  for (unsigned i = 0; i < oldStr.length(); ++i) oldStr.setCharAt(i, '\0');
  for (unsigned i = 0; i < newPin.length(); ++i) newPin.setCharAt(i, '\0');
  if (sent) {
    showToast("Sending PIN change...", false);
    clearPinBoxes();
    hideKeyboard();
    displayRefresh();
  } else {
    showToast(!state.connected ? "S3 is offline"
              : (oldStr.length() < 12 || newPin.length() < 12)
                    ? "PIN must be at least 12 characters"
                    : (oldStr.length() > 63 || newPin.length() > 63)
                          ? "PIN must be at most 63 characters"
                          : "Could not send PIN change",
              true);
  }
}

void onSetPin(lv_event_t *) {
  if (!pinNewBox) return;
  String newPin;
  if (!readNewPin(newPin)) return;
  const bool sent = displaySetPin(newPin);
  for (unsigned i = 0; i < newPin.length(); ++i) newPin.setCharAt(i, '\0');
  if (sent) {
    showToast("Setting PIN...", false);
    clearPinBoxes();
    hideKeyboard();
    displayRefresh();
  } else {
    showToast("S3 is offline", true);
  }
}

lv_obj_t *makePinBox(lv_obj_t *parent, const char *placeholder) {
  lv_obj_t *box = lv_textarea_create(parent);
  lv_obj_set_width(box, LV_PCT(100));
  lv_obj_set_height(box, 36);
  lv_textarea_set_password_mode(box, true);
  lv_textarea_set_one_line(box, true);
  lv_textarea_set_max_length(box, 64);
  lv_textarea_set_placeholder_text(box, placeholder);
  attachTextInput(box);
  return box;
}

void renderSettings() {
  lv_obj_t *bright = makeCard(pageHost);
  makeWrapped(bright, "Display", &lv_font_montserrat_16, kAccent);
  lv_obj_t *autoRow = makeRow(bright);
  makeWrapped(autoRow, "Auto brightness (LDR)", &lv_font_montserrat_14, kText);
  swAuto = lv_switch_create(autoRow);
  setSwitch(swAuto, autoBrightnessEnabled());
  lv_obj_add_event_cb(swAuto, onAutoToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  settingsBrightLabel = makeWrapped(bright, "Brightness", &lv_font_montserrat_12, kMuted);
  settingsSlider = lv_slider_create(bright);
  lv_obj_set_width(settingsSlider, LV_PCT(100));
  lv_slider_set_range(settingsSlider, 20, 255);
  lv_obj_add_event_cb(settingsSlider, onBrightSlider, LV_EVENT_VALUE_CHANGED, nullptr);

  lv_obj_t *pin = makeCard(pageHost);
  builtPinCustom = state.pinCustom ? 1 : 0;
  if (state.pinCustom) {
    makeWrapped(pin, "Change FIDO PIN", &lv_font_montserrat_16, kAccent);
    makeWrapped(pin, "Sent over the local UART only.", &lv_font_montserrat_12, kMuted);
    pinOldBox = makePinBox(pin, "Current PIN");
    pinNewBox = makePinBox(pin, "New PIN (12+)");
    pinConfirmBox = makePinBox(pin, "Confirm new PIN");
    makeAction(pin, "Change", 110, kWarn, onChangePin, nullptr);
  } else {
    makeWrapped(pin, "Set FIDO PIN", &lv_font_montserrat_16, kAccent);
    makeWrapped(pin, "No custom PIN yet. Sent over the local UART only.", &lv_font_montserrat_12, kMuted);
    pinOldBox = nullptr;
    pinNewBox = makePinBox(pin, "New PIN (12+)");
    pinConfirmBox = makePinBox(pin, "Confirm new PIN");
    makeAction(pin, "Set PIN", 110, kOk, onSetPin, nullptr);
  }

  lv_obj_t *help = makeCard(pageHost);
  makeWrapped(help,
              "SW1 short-press sleeps the panel. Long-press turns S3 radios off. "
              "Status-bar badges: 1 = S3, 2 = display.",
              &lv_font_montserrat_12, kMuted);
  syncBrightnessWidgets();
}

void renderPage() {
  const uint32_t t0 = micros();
  uiBusy = true;
  disarmKeyboard();
  clearHost();
  switch (page) {
    case Page::Home: renderHome(); break;
    case Page::Radio: renderRadio(); break;
    case Page::RadioDsp: renderRadioDsp(); break;
    case Page::Codes: renderCodes(); break;
    case Page::Settings: renderSettings(); break;
  }
  highlightTabs();
  if (pageHost) lv_obj_scroll_to_y(pageHost, 0, LV_ANIM_OFF);
  uiBusy = false;
  Serial.printf("[PERF] renderPage %d %u us\n", static_cast<int>(page),
                static_cast<unsigned>(micros() - t0));
  logLvglMem("page");
}

void updateStatusBar() {
  if (clockLabel) {
    char clock[16];
    formatClock(clock, sizeof(clock));
    if (strcmp(lv_label_get_text(clockLabel), clock) != 0)
      lv_label_set_text(clockLabel, clock);
  }
  // Battery: unknown while the link is down, hidden when the S3 never
  // reports a battery, "N/A" when it reports one without a usable reading.
  const bool batHidden = state.connected && !state.batReported;
  const bool batKnown = state.connected && state.batReported && state.batteryPresent &&
                        state.batteryPercent >= 0;
  if (batLabel) {
    setFormVisible(batLabel, !batHidden);
    char text[8];
    if (!state.connected) snprintf(text, sizeof(text), "--%%");
    else if (!batKnown) snprintf(text, sizeof(text), "N/A");
    else snprintf(text, sizeof(text), "%d%%", state.batteryPercent);
    if (strcmp(lv_label_get_text(batLabel), text) != 0) lv_label_set_text(batLabel, text);
  }
  if (batIcon) {
    setFormVisible(batIcon, !batHidden);
    const char *icon = LV_SYMBOL_BATTERY_EMPTY;
    if (batKnown) {
      if (state.charging) icon = LV_SYMBOL_CHARGE;
      else if (state.batteryPercent >= 80) icon = LV_SYMBOL_BATTERY_FULL;
      else if (state.batteryPercent >= 50) icon = LV_SYMBOL_BATTERY_3;
      else if (state.batteryPercent >= 20) icon = LV_SYMBOL_BATTERY_2;
      else if (state.batteryPercent >= 5) icon = LV_SYMBOL_BATTERY_1;
    }
    if (strcmp(lv_label_get_text(batIcon), icon) != 0) lv_label_set_text(batIcon, icon);
    lv_obj_set_style_text_color(batIcon, batKnown ? kText : kMuted, 0);
  }
  const LinkLight wifi1 = s3WifiLight();
  const LinkLight wifi2 = dspWifiLight();
  const LinkLight ble1 = s3BleLight();
  const LinkLight ble2 = dspBleLight();
  if (wifiIcon) lv_obj_set_style_text_color(wifiIcon, linkColor(bestLight(wifi1, wifi2)), 0);
  if (bleIcon) lv_obj_set_style_text_color(bleIcon, linkColor(bestLight(ble1, ble2)), 0);
  const lv_color_t uartColor = state.connected ? kOk : (state.linkLost ? kDanger : kMuted);
  if (uartIcon) {
    const char *uartText = state.connected ? "UART" : (state.linkLost ? "S3 OFF" : "S3 ...");
    if (strcmp(lv_label_get_text(uartIcon), uartText) != 0) lv_label_set_text(uartIcon, uartText);
    lv_obj_set_style_text_color(uartIcon, uartColor, 0);
  }
  if (offlineBanner) {
    if (state.connected) {
      if (!lv_obj_has_flag(offlineBanner, LV_OBJ_FLAG_HIDDEN)) lv_obj_add_flag(offlineBanner, LV_OBJ_FLAG_HIDDEN);
    } else {
      const char *msg = state.linkLost ? "S3 OFFLINE - link lost, waiting for controller"
                                       : "Waiting for S3 controller...";
      if (strcmp(lv_label_get_text(offlineBanner), msg) != 0) lv_label_set_text(offlineBanner, msg);
      lv_obj_set_style_text_color(offlineBanner, state.linkLost ? kDanger : kWarn, 0);
      if (lv_obj_has_flag(offlineBanner, LV_OBJ_FLAG_HIDDEN)) lv_obj_clear_flag(offlineBanner, LV_OBJ_FLAG_HIDDEN);
    }
  }
  if (shadeUartIcon) lv_obj_set_style_text_color(shadeUartIcon, uartColor, 0);
  if (shadeUartLabel)
    lv_label_set_text(shadeUartLabel, state.connected ? "S3 UART  connected" : "S3 UART  offline");
  setBadgeLight(wifiBadge1, "1", wifi1);
  setBadgeLight(wifiBadge2, "2", wifi2);
  setBadgeLight(bleBadge1, "1", ble1);
  setBadgeLight(bleBadge2, "2", ble2);
  if (wifiBadge) lv_label_set_text(wifiBadge, "");
  if (bleConnCount) {
    if (state.connected && state.bleEnabled && state.bleCount >= 2) {
      lv_label_set_text(bleConnCount, "2");
      lv_obj_set_style_text_color(bleConnCount, kOk, 0);
      lv_obj_clear_flag(bleConnCount, LV_OBJ_FLAG_HIDDEN);
    } else {
      lv_label_set_text(bleConnCount, "");
      lv_obj_add_flag(bleConnCount, LV_OBJ_FLAG_HIDDEN);
    }
  }
  if (bleBadge) lv_label_set_text(bleBadge, "");
  if (shadeWifiLabel) lv_obj_set_style_text_color(shadeWifiLabel, linkColor(wifi1), 0);
  if (shadeBleLabel) {
    lv_obj_set_style_text_color(shadeBleLabel, linkColor(ble1), 0);
    if (state.connected && state.bleCount >= 2) lv_label_set_text(shadeBleLabel, "S3 Bluetooth  1  (2)");
    else lv_label_set_text(shadeBleLabel, "S3 Bluetooth  1");
  }
  if (shadeDspWifiLabel) lv_obj_set_style_text_color(shadeDspWifiLabel, linkColor(wifi2), 0);
  if (shadeDspBleLabel) lv_obj_set_style_text_color(shadeDspBleLabel, linkColor(ble2), 0);
}

uint32_t signatureOf() {
  uint32_t value = (state.connected ? 1u : 0u) | (state.usb ? 2u : 0u) | (state.wifi ? 4u : 0u) |
                   (state.bleEnabled ? 8u : 0u) | (state.ble ? 16u : 0u) |
                   (state.pending ? 32u : 0u) | (state.rtcGood ? 64u : 0u) |
                   (state.charging ? 128u : 0u) | (state.pinSet ? 256u : 0u) |
                   (dsp.wifiEnabled ? 512u : 0u) | (dsp.bleEnabled ? 1024u : 0u) |
                   (dsp.wifiConnected ? 2048u : 0u) | (dsp.scanning ? 4096u : 0u);
  value ^= static_cast<uint32_t>(state.batteryPercent + 1) << 13;
  value ^= static_cast<uint32_t>(state.networkCount) << 20;
  value ^= static_cast<uint32_t>(state.savedWifiCount) << 18;
  for (int i = 0; i < state.savedWifiCount; i++)
    value ^= (state.savedWifi[i].connected ? 0x111u : 0u) << (i * 3);
  for (int i = 0; i < state.bleBondCount; i++)
    value ^= (state.bleBonds[i].connected ? 0x91u : 0u) << (i + 2);
  value ^= static_cast<uint32_t>(dsp.networkCount) << 24;
  value ^= static_cast<uint32_t>(state.otpCount) << 28;
  value ^= state.nonce;
  value ^= state.staSsid.length() << 8;
  value ^= state.ip.length() << 10;
  value ^= state.apSsid.length() << 14;
  value ^= static_cast<uint32_t>(state.rssi & 0xFF) << 16;
  value ^= dsp.ssid.length() << 18;
  value ^= state.notice.length() << 4;
  value ^= dsp.status.length() << 6;
  if (state.time.length()) value ^= static_cast<uint32_t>(state.time[0]) << 12;
  return value;
}

#if 0
void runHeapWalk() {
  logHeap("ui-home");
  page = Page::Radio;
  renderPage();
  lv_timer_handler();
  logHeap("ui-radio");
  page = Page::RadioDsp;
  renderPage();
  lv_timer_handler();
  logHeap("ui-dsp");
  if (pageHost) {
    lv_obj_scroll_to_y(pageHost, 120, LV_ANIM_ON);
    lv_timer_handler();
    logHeap("ui-scroll");
    lv_obj_scroll_to_y(pageHost, 0, LV_ANIM_OFF);
  }
  page = Page::Codes;
  renderPage();
  lv_timer_handler();
  logHeap("ui-codes");
  page = Page::Settings;
  renderPage();
  lv_timer_handler();
  logHeap("ui-settings");
  openShade();
  lv_timer_handler();
  logHeap("ui-shade");
  closeShade();
  lv_timer_handler();
  page = Page::Home;
  renderPage();
  lv_timer_handler();
  logHeap("ui-walk-done");
}

#endif

void advanceHeapRadioTest(uint32_t now) {
  (void)now;
  // Production firmware stays on Home after boot. The old 1.8 s tab walk
  // rebuilt every page (now including up to 30 account rows) and crashed
  // LVGL with LoadProhibited inside lv_obj_add_state.
  heapPhase = HeapPhase::Done;
}

void serviceRadioAwaits() {
  const uint32_t now = millis();
  if (!state.connected) {
    // Link lost mid-transaction: nothing can confirm these any more.
    s3WifiAwaiting = s3StaAwaiting = s3BleAwaiting = false;
    confirmDeleteIdx = -1;
    if (otpDetailIdx >= 0) hideOtpDetail();
    return;
  }
  if (s3WifiAwaiting) {
    if (state.connected && state.ap == s3WifiExpect) s3WifiAwaiting = false;
    else if ((int32_t)(now - s3WifiUntil) >= 0) {
      s3WifiAwaiting = false;
      showToast("S3 Wi-Fi was not confirmed", true);
    }
  }
  if (s3StaAwaiting) {
    if (state.connected && state.staEnabled == s3StaExpect) s3StaAwaiting = false;
    else if ((int32_t)(now - s3StaUntil) >= 0) {
      s3StaAwaiting = false;
      showToast("S3 station Wi-Fi was not confirmed", true);
    }
  }
  if (s3BleAwaiting) {
    if (state.connected && state.bleEnabled == s3BleExpect) s3BleAwaiting = false;
    else if ((int32_t)(now - s3BleUntil) >= 0) {
      s3BleAwaiting = false;
      showToast("S3 Bluetooth was not confirmed", true);
    }
  }
}

void refreshScanListsIfNeeded() {
  static int lastNet = -1, lastDsp = -1;
  static uint32_t lastNetSig, lastDspSig;
  const uint32_t link = state.connected ? 0x5A5A5A5Au : 0u;
  uint32_t sig = static_cast<uint32_t>(state.networkCount) ^ link;
  for (int i = 0; i < state.networkCount; i++)
    sig = (sig * 33u) ^ static_cast<uint32_t>(state.networks[i].ssid.length()) ^
          static_cast<uint32_t>(state.networks[i].rssi);
  if (page == Page::Radio && scanList &&
      (lastNet != state.networkCount || lastNetSig != sig)) {
    if (!keyboardVisible() && !touchActive()) {
      lastNet = state.networkCount;
      lastNetSig = sig;
      refreshNetworks();
    }
  }
  static int lastSaved = -1;
  static uint32_t lastSavedSig;
  uint32_t savedSig = static_cast<uint32_t>(state.savedWifiCount) ^ link;
  for (int i = 0; i < state.savedWifiCount; i++)
    savedSig = (savedSig * 33u) ^ static_cast<uint32_t>(state.savedWifi[i].ssid.length()) ^
               (state.savedWifi[i].connected ? 0xA5u : 0u);
  if (page == Page::Radio && savedWifiList &&
      (lastSaved != state.savedWifiCount || lastSavedSig != savedSig)) {
    if (!keyboardVisible() && !touchActive()) {
      lastSaved = state.savedWifiCount;
      lastSavedSig = savedSig;
      fillSavedWifiList();
    }
  }
  sig = static_cast<uint32_t>(dsp.networkCount);
  for (int i = 0; i < dsp.networkCount; i++)
    sig = (sig * 33u) ^ static_cast<uint32_t>(dsp.networks[i].ssid.length()) ^
          static_cast<uint32_t>(dsp.networks[i].rssi);
  if (page == Page::RadioDsp && dspScanList &&
      (lastDsp != dsp.networkCount || lastDspSig != sig)) {
    if (!keyboardVisible() && !touchActive()) {
      lastDsp = dsp.networkCount;
      lastDspSig = sig;
      fillDspNetworkList();
    }
  }
  static int lastBleDev = -1, lastBleBond = -1;
  static uint32_t lastBleSig;
  static bool lastBleScan;
  uint32_t bleSig = static_cast<uint32_t>(state.bleDeviceCount + (state.bleBondCount << 8) +
                                          (state.bleCount << 16)) ^ link;
  for (int i = 0; i < state.bleDeviceCount; i++)
    bleSig = (bleSig * 33u) ^ static_cast<uint32_t>(state.bleDevices[i].addr.length()) ^
             static_cast<uint32_t>(state.bleDevices[i].rssi);
  for (int i = 0; i < state.bleBondCount; i++)
    bleSig = (bleSig * 33u) ^ (state.bleBonds[i].connected ? 0x5Au : 0u) ^
             static_cast<uint32_t>(state.bleBonds[i].addr.length());
  if (page == Page::Radio && (bleScanList || bleBondList) &&
      (lastBleDev != state.bleDeviceCount || lastBleBond != state.bleBondCount ||
       lastBleSig != bleSig || lastBleScan != state.bleScanning)) {
    if (!keyboardVisible() && !touchActive()) {
      lastBleDev = state.bleDeviceCount;
      lastBleBond = state.bleBondCount;
      lastBleSig = bleSig;
      lastBleScan = state.bleScanning;
      fillBleLists();
    }
  }
}

void logStatusIfChanged() {
  static uint32_t lastBits = 0xFFFFFFFFu;
  const uint32_t bits =
      (state.connected ? 1u : 0u) | (state.usb ? 2u : 0u) | (state.ap ? 4u : 0u) |
      (state.station ? 8u : 0u) | (state.bleEnabled ? 16u : 0u) | (state.ble ? 32u : 0u) |
      (state.pending ? 64u : 0u) |
      (static_cast<uint32_t>(state.batteryPercent + 1) & 0xFFu) << 8 |
      (dsp.wifiEnabled ? 1u << 16 : 0u) | (dsp.bleEnabled ? 1u << 17 : 0u);
  if (bits == lastBits) return;
  lastBits = bits;
  char clock[16];
  formatClock(clock, sizeof(clock));
  Serial.printf("[STATUS] link=%d usb=%d ap=%d sta=%d ble=%d linked=%d bat=%d pending=%d time=%s\n",
                state.connected ? 1 : 0, state.usb ? 1 : 0, state.ap ? 1 : 0,
                state.station ? 1 : 0, state.bleEnabled ? 1 : 0, state.ble ? 1 : 0,
                state.batteryPercent, state.pending ? 1 : 0, clock);
}

void updateBlePairOverlay() {
  if (!blePairOverlay) return;
  if (!state.connected || !state.blePairPending) {
    if (!lv_obj_has_flag(blePairOverlay, LV_OBJ_FLAG_HIDDEN)) {
      if (keyboard && blePairPassBox && lv_keyboard_get_textarea(keyboard) == blePairPassBox)
        hideKeyboard();
      lv_obj_add_flag(blePairOverlay, LV_OBJ_FLAG_HIDDEN);
    }
    return;
  }
  const char *mode = state.blePairMode.c_str();
  const char *who = state.blePairName.isEmpty() ? state.blePairAddr.c_str()
                                               : state.blePairName.c_str();
  if (blePairTitle && strcmp(lv_label_get_text(blePairTitle), "Bluetooth pairing") != 0)
    lv_label_set_text(blePairTitle, "Bluetooth pairing");
  if (blePairDetail) {
    char line[96];
    snprintf(line, sizeof(line), "%s\n%s", who ? who : "Unknown device",
             state.blePairAddr.c_str());
    if (strcmp(lv_label_get_text(blePairDetail), line) != 0) lv_label_set_text(blePairDetail, line);
  }
  const bool confirm = state.blePairMode == "confirm";
  const bool display = state.blePairMode == "display";
  const bool entry = state.blePairMode == "entry";
  if (blePairKey) {
    if (confirm || display) {
      char keyText[12];
      snprintf(keyText, sizeof(keyText), "%06u", static_cast<unsigned>(state.blePairPasskey));
      if (strcmp(lv_label_get_text(blePairKey), keyText) != 0) lv_label_set_text(blePairKey, keyText);
      lv_obj_clear_flag(blePairKey, LV_OBJ_FLAG_HIDDEN);
    } else {
      lv_label_set_text(blePairKey, entry ? "Enter the passkey shown on the other device" : "");
      if (entry) lv_obj_clear_flag(blePairKey, LV_OBJ_FLAG_HIDDEN);
      else lv_obj_add_flag(blePairKey, LV_OBJ_FLAG_HIDDEN);
    }
  }
  auto vis = [](lv_obj_t *obj, bool show) {
    if (!obj) return;
    if (show) lv_obj_clear_flag(obj, LV_OBJ_FLAG_HIDDEN);
    else lv_obj_add_flag(obj, LV_OBJ_FLAG_HIDDEN);
  };
  vis(blePairAcceptBtn, confirm || display);
  vis(blePairRejectBtn, confirm || display || entry);
  vis(blePairSendBtn, entry);
  vis(blePairPassBox, entry);
  if (blePairAcceptBtn) {
    lv_obj_t *lbl = lv_obj_get_child(blePairAcceptBtn, 0);
    if (lbl) lv_label_set_text(lbl, display ? "Done" : "Accept");
  }
  if (blePairRejectBtn) {
    lv_obj_t *lbl = lv_obj_get_child(blePairRejectBtn, 0);
    if (lbl) lv_label_set_text(lbl, "Reject");
  }
  lv_obj_clear_flag(blePairOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_move_foreground(blePairOverlay);
  if (keyboard) lv_obj_move_foreground(keyboard);
  (void)mode;
}

void refreshLiveStatus() {
  serviceRadioAwaits();
  updateStatusBar();
  refreshHomeStatus();
  refreshNetworkDetails();
  updateFidoRequestOverlay();
  syncRadioSwitches();
  if (dspStatusLabel && strcmp(lv_label_get_text(dspStatusLabel), dsp.status.c_str()) != 0)
    lv_label_set_text(dspStatusLabel, dsp.status.c_str());
  refreshCodesLive();
  refreshScanListsIfNeeded();
  updateBlePairOverlay();
  logStatusIfChanged();
}

void createOtpDetailOverlay(lv_obj_t *root) {
  if (!root) return;
  otpDetailOverlay = lv_obj_create(root);
  lv_obj_set_pos(otpDetailOverlay, 0, 0);
  lv_obj_set_size(otpDetailOverlay, kWidth, kHeight);
  lv_obj_set_style_bg_color(otpDetailOverlay, lv_color_hex(0x05070C), 0);
  lv_obj_set_style_bg_opa(otpDetailOverlay, LV_OPA_80, 0);
  lv_obj_set_style_border_width(otpDetailOverlay, 0, 0);
  lv_obj_set_style_pad_all(otpDetailOverlay, 0, 0);
  lv_obj_clear_flag(otpDetailOverlay, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(otpDetailOverlay, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(otpDetailOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(otpDetailOverlay, onOtpDetailScrim, LV_EVENT_CLICKED, nullptr);
  lv_obj_t *card = lv_obj_create(otpDetailOverlay);
  lv_obj_set_size(card, 400, LV_SIZE_CONTENT);
  lv_obj_center(card);
  lv_obj_set_style_bg_color(card, kCard, 0);
  lv_obj_set_style_bg_opa(card, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(card, 0, 0);
  lv_obj_set_style_radius(card, 8, 0);
  lv_obj_set_style_pad_all(card, 12, 0);
  lv_obj_set_style_pad_row(card, 6, 0);
  lv_obj_set_flex_flow(card, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(card, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(card, LV_OBJ_FLAG_CLICKABLE);
  makeLabel(card, "Account details", &lv_font_montserrat_14, kAccent);
  makeLabel(card, "Issuer", &lv_font_montserrat_12, kMuted);
  otpDetailIssuer = makeLabel(card, "—", &lv_font_montserrat_12, kText);
  lv_label_set_long_mode(otpDetailIssuer, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(otpDetailIssuer, LV_PCT(100));
  makeLabel(card, "Account", &lv_font_montserrat_12, kMuted);
  otpDetailAccount = makeLabel(card, "—", &lv_font_montserrat_12, kText);
  lv_label_set_long_mode(otpDetailAccount, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(otpDetailAccount, LV_PCT(100));
  otpDetailMeta = makeLabel(card, "", &lv_font_montserrat_12, kMuted);
  lv_label_set_long_mode(otpDetailMeta, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(otpDetailMeta, LV_PCT(100));
  otpDetailCode = makeLabel(card, "------", &lv_font_montserrat_14, kAccent);
  otpDetailCount = makeLabel(card, "--", &lv_font_montserrat_12, kMuted);
  makeLabel(card, "The secret stays on the S3.", &lv_font_montserrat_12, kMuted);
  lv_obj_t *btns = makeRow(card);
  makeAction(btns, "Type", 90, kOk, onTypeOtpDetail, nullptr);
  makeAction(btns, "Close", 90, kMuted, onCloseOtpDetail, nullptr);
}

}  // namespace


void FidokeyUi::begin() {
  bootMs = millis();
  lv_obj_t *root = lv_obj_create(nullptr);
  lv_obj_set_size(root, kWidth, kHeight);
  lv_obj_set_style_bg_color(root, kBg, 0);
  lv_obj_set_style_bg_opa(root, LV_OPA_COVER, 0);
  lv_obj_clear_flag(root, LV_OBJ_FLAG_SCROLLABLE);
  lv_scr_load(root);

  lv_obj_t *statusBar = lv_obj_create(root);
  lv_obj_set_pos(statusBar, 0, 0);
  lv_obj_set_size(statusBar, kWidth, kStatusH);
  lv_obj_set_style_bg_color(statusBar, kBar, 0);
  lv_obj_set_style_bg_opa(statusBar, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(statusBar, 0, 0);
  lv_obj_set_style_radius(statusBar, 0, 0);
  lv_obj_set_style_pad_all(statusBar, 0, 0);
  lv_obj_clear_flag(statusBar, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_event_cb(statusBar, onStatusBar, LV_EVENT_CLICKED, nullptr);

  clockLabel = makeLabel(statusBar, "--:--", &lv_font_montserrat_14, kText);
  lv_obj_set_pos(clockLabel, 10, 8);

  wifiIcon = makeLabel(statusBar, LV_SYMBOL_WIFI, &lv_font_montserrat_14, kMuted);
  lv_obj_set_pos(wifiIcon, 272, 2);
  wifiBadge = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(wifiBadge, 270, 18);
  lv_obj_add_flag(wifiBadge, LV_OBJ_FLAG_HIDDEN);
  wifiBadge1 = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(wifiBadge1, 268, 18);
  wifiBadge2 = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(wifiBadge2, 282, 18);
  bleIcon = makeLabel(statusBar, LV_SYMBOL_BLUETOOTH, &lv_font_montserrat_14, kMuted);
  lv_obj_set_pos(bleIcon, 316, 2);
  bleBadge = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(bleBadge, 314, 18);
  lv_obj_add_flag(bleBadge, LV_OBJ_FLAG_HIDDEN);
  bleBadge1 = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(bleBadge1, 312, 18);
  bleBadge2 = makeLabel(statusBar, "", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(bleBadge2, 326, 18);
  bleConnCount = makeLabel(statusBar, "2", &lv_font_montserrat_12, kOk);
  lv_obj_set_pos(bleConnCount, 334, 2);
  lv_obj_add_flag(bleConnCount, LV_OBJ_FLAG_HIDDEN);
  uartIcon = makeLabel(statusBar, "UART", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(uartIcon, 354, 10);
  batIcon = makeLabel(statusBar, LV_SYMBOL_BATTERY_FULL, &lv_font_montserrat_14, kText);
  lv_obj_set_pos(batIcon, 410, 8);
  batLabel = makeLabel(statusBar, "--%", &lv_font_montserrat_12, kMuted);
  lv_obj_set_pos(batLabel, 432, 10);

  pageHost = lv_obj_create(root);
  lv_obj_set_pos(pageHost, 0, kStatusH + 4);
  lv_obj_set_size(pageHost, kWidth, kHeight - kStatusH - kTabH - 8);
  lv_obj_set_style_bg_color(pageHost, kBg, 0);
  lv_obj_set_style_bg_opa(pageHost, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(pageHost, 0, 0);
  lv_obj_set_style_pad_all(pageHost, 0, 0);
  lv_obj_set_style_pad_left(pageHost, 8, 0);
  configureScroller(pageHost);

  tabBar = lv_obj_create(root);
  lv_obj_set_pos(tabBar, 0, kHeight - kTabH);
  lv_obj_set_size(tabBar, kWidth, kTabH);
  lv_obj_set_style_bg_color(tabBar, kBar, 0);
  lv_obj_set_style_bg_opa(tabBar, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(tabBar, 0, 0);
  lv_obj_set_style_radius(tabBar, 0, 0);
  lv_obj_set_style_pad_all(tabBar, 0, 0);
  lv_obj_clear_flag(tabBar, LV_OBJ_FLAG_SCROLLABLE);
  tabBtns[0] = makeTab(tabBar, "Home", 0, Page::Home);
  tabBtns[1] = makeTab(tabBar, "Radio", kTabW, Page::Radio);
  tabBtns[2] = makeTab(tabBar, "DSP", kTabW * 2, Page::RadioDsp);
  tabBtns[3] = makeTab(tabBar, "Codes", kTabW * 3, Page::Codes);
  tabBtns[4] = makeTab(tabBar, "Settings", kTabW * 4, Page::Settings);

  // Slim strip under the status bar, visible only while the S3 link is down.
  // Not clickable, so touches fall through to the page below it.
  offlineBanner = makeLabel(root, "Waiting for S3 controller...", &lv_font_montserrat_12, kWarn);
  lv_obj_set_pos(offlineBanner, 0, kStatusH);
  lv_obj_set_size(offlineBanner, kWidth, 18);
  lv_obj_set_style_bg_color(offlineBanner, kBar, 0);
  lv_obj_set_style_bg_opa(offlineBanner, LV_OPA_90, 0);
  lv_obj_set_style_text_align(offlineBanner, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_long_mode(offlineBanner, LV_LABEL_LONG_DOT);

  toast = makeLabel(root, "", &lv_font_montserrat_12, kOk);
  lv_obj_align(toast, LV_ALIGN_BOTTOM_MID, 0, -(kTabH + 4));
  lv_obj_add_flag(toast, LV_OBJ_FLAG_HIDDEN);

  resetOverlay = lv_obj_create(root);
  lv_obj_set_pos(resetOverlay, 0, 0);
  lv_obj_set_size(resetOverlay, kWidth, kHeight);
  lv_obj_set_style_bg_color(resetOverlay, lv_color_hex(0x05070C), 0);
  lv_obj_set_style_bg_opa(resetOverlay, LV_OPA_80, 0);
  lv_obj_set_style_border_width(resetOverlay, 0, 0);
  lv_obj_set_style_pad_all(resetOverlay, 0, 0);
  lv_obj_clear_flag(resetOverlay, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(resetOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(resetOverlay, onResetCompleteTap, LV_EVENT_CLICKED, nullptr);
  lv_obj_t *resetCard = lv_obj_create(resetOverlay);
  lv_obj_set_size(resetCard, 320, LV_SIZE_CONTENT);
  lv_obj_center(resetCard);
  lv_obj_set_style_bg_color(resetCard, kCard, 0);
  lv_obj_set_style_bg_opa(resetCard, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(resetCard, 0, 0);
  lv_obj_set_style_radius(resetCard, 8, 0);
  lv_obj_set_style_pad_all(resetCard, 16, 0);
  lv_obj_set_flex_flow(resetCard, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(resetCard, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_clear_flag(resetCard, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_t *resetTitle = makeWrapped(resetCard, "Reset complete", &lv_font_montserrat_16, kOk);
  lv_obj_set_style_text_align(resetTitle, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_t *resetHint = makeWrapped(resetCard, "Tap to dismiss", &lv_font_montserrat_12, kMuted);
  lv_obj_set_style_text_align(resetHint, LV_TEXT_ALIGN_CENTER, 0);

  cdOverlay = lv_obj_create(root);
  lv_obj_set_pos(cdOverlay, 0, 0);
  lv_obj_set_size(cdOverlay, kWidth, kHeight);
  lv_obj_set_style_bg_color(cdOverlay, lv_color_hex(0x200000), 0);
  lv_obj_set_style_bg_opa(cdOverlay, LV_OPA_90, 0);
  lv_obj_set_style_border_width(cdOverlay, 0, 0);
  lv_obj_clear_flag(cdOverlay, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(cdOverlay, LV_OBJ_FLAG_HIDDEN);
  cdNumber = lv_label_create(cdOverlay);
  lv_obj_set_style_text_font(cdNumber, &lv_font_montserrat_48, 0);
  lv_obj_set_style_text_color(cdNumber, kDanger, 0);
  lv_label_set_text(cdNumber, "10");
  lv_obj_align(cdNumber, LV_ALIGN_CENTER, 0, -30);
  cdHint = lv_label_create(cdOverlay);
  lv_obj_set_style_text_font(cdHint, &lv_font_montserrat_16, 0);
  lv_obj_set_style_text_color(cdHint, kText, 0);
  lv_obj_set_style_text_align(cdHint, LV_TEXT_ALIGN_CENTER, 0);
  lv_label_set_text(cdHint, "");
  lv_obj_align(cdHint, LV_ALIGN_CENTER, 0, 40);

  blePairOverlay = lv_obj_create(root);
  lv_obj_set_pos(blePairOverlay, 0, 0);
  lv_obj_set_size(blePairOverlay, kWidth, kHeight);
  lv_obj_set_style_bg_color(blePairOverlay, lv_color_hex(0x05070C), 0);
  lv_obj_set_style_bg_opa(blePairOverlay, LV_OPA_80, 0);
  lv_obj_set_style_border_width(blePairOverlay, 0, 0);
  lv_obj_set_style_pad_all(blePairOverlay, 0, 0);
  lv_obj_clear_flag(blePairOverlay, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(blePairOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_t *pairCard = lv_obj_create(blePairOverlay);
  lv_obj_set_size(pairCard, 360, LV_SIZE_CONTENT);
  lv_obj_center(pairCard);
  lv_obj_set_style_bg_color(pairCard, kCard, 0);
  lv_obj_set_style_bg_opa(pairCard, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(pairCard, 0, 0);
  lv_obj_set_style_radius(pairCard, 8, 0);
  lv_obj_set_style_pad_all(pairCard, 12, 0);
  lv_obj_set_style_pad_row(pairCard, 8, 0);
  lv_obj_set_flex_flow(pairCard, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(pairCard, LV_OBJ_FLAG_SCROLLABLE);
  blePairTitle = makeWrapped(pairCard, "Bluetooth pairing", &lv_font_montserrat_16, kAccent);
  blePairDetail = makeWrapped(pairCard, "", &lv_font_montserrat_12, kText);
  blePairKey = makeWrapped(pairCard, "", &lv_font_montserrat_16, kOk);
  lv_obj_set_style_text_align(blePairKey, LV_TEXT_ALIGN_CENTER, 0);
  blePairPassBox = lv_textarea_create(pairCard);
  lv_obj_set_width(blePairPassBox, LV_PCT(100));
  lv_obj_set_height(blePairPassBox, 36);
  lv_textarea_set_one_line(blePairPassBox, true);
  lv_textarea_set_max_length(blePairPassBox, 6);
  lv_textarea_set_placeholder_text(blePairPassBox, "6-digit passkey");
  lv_textarea_set_accepted_chars(blePairPassBox, "0123456789");
  attachTextInput(blePairPassBox);
  lv_obj_t *pairBtns = makeRow(pairCard);
  blePairRejectBtn = makeAction(pairBtns, "Reject", 110, kWarn, onBlePairReject, nullptr);
  blePairAcceptBtn = makeAction(pairBtns, "Accept", 110, kOk, onBlePairAccept, nullptr);
  blePairSendBtn = makeAction(pairBtns, "Send", 90, kOk, onBlePasskeySend, nullptr);

  createOtpDetailOverlay(root);

  fidoOverlay = lv_obj_create(root);
  lv_obj_set_pos(fidoOverlay, 0, 0);
  lv_obj_set_size(fidoOverlay, kWidth, kHeight);
  lv_obj_set_style_bg_color(fidoOverlay, lv_color_hex(0x05070C), 0);
  lv_obj_set_style_bg_opa(fidoOverlay, LV_OPA_80, 0);
  lv_obj_set_style_border_width(fidoOverlay, 0, 0);
  lv_obj_set_style_pad_all(fidoOverlay, 0, 0);
  lv_obj_clear_flag(fidoOverlay, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(fidoOverlay, LV_OBJ_FLAG_HIDDEN);
  lv_obj_clear_flag(fidoOverlay, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_t *fidoCard = lv_obj_create(fidoOverlay);
  lv_obj_set_size(fidoCard, 360, LV_SIZE_CONTENT);
  lv_obj_center(fidoCard);
  lv_obj_set_style_bg_color(fidoCard, kCard, 0);
  lv_obj_set_style_bg_opa(fidoCard, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(fidoCard, 0, 0);
  lv_obj_set_style_radius(fidoCard, 8, 0);
  lv_obj_set_style_pad_all(fidoCard, 12, 0);
  lv_obj_set_style_pad_row(fidoCard, 8, 0);
  lv_obj_set_flex_flow(fidoCard, LV_FLEX_FLOW_COLUMN);
  lv_obj_clear_flag(fidoCard, LV_OBJ_FLAG_SCROLLABLE);
  fidoTitle = makeWrapped(fidoCard, "FIDO request", &lv_font_montserrat_16, kAccent);
  fidoDetail = makeWrapped(fidoCard, "", &lv_font_montserrat_14, kText);
  lv_obj_t *fidoBtns = makeRow(fidoCard);
  makeAction(fidoBtns, "Reject", 140, kDanger, onReject, nullptr);
  makeAction(fidoBtns, "Approve", 140, kOk, onApprove, nullptr);

  scrim = lv_obj_create(root);
  lv_obj_set_pos(scrim, 0, kStatusH);
  lv_obj_set_size(scrim, kWidth, kHeight - kStatusH);
  lv_obj_set_style_bg_color(scrim, lv_color_hex(0x05070C), 0);
  lv_obj_set_style_bg_opa(scrim, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(scrim, 0, 0);
  lv_obj_set_style_radius(scrim, 0, 0);
  lv_obj_add_flag(scrim, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(scrim, onScrim, LV_EVENT_CLICKED, nullptr);

  shade = lv_obj_create(root);
  lv_obj_set_pos(shade, 0, -kShadeH);
  lv_obj_set_size(shade, kWidth, kShadeH);
  lv_obj_set_style_bg_color(shade, kShade, 0);
  lv_obj_set_style_bg_opa(shade, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(shade, 0, 0);
  lv_obj_set_style_radius(shade, 0, 0);
  lv_obj_set_style_pad_all(shade, 12, 0);
  lv_obj_set_style_pad_row(shade, 6, 0);
  configureScroller(shade);
  makeWrapped(shade, "Quick settings", &lv_font_montserrat_14, kAccent);
  lv_obj_t *uartRow = makeRow(shade);
  shadeUartIcon = makeLabel(uartRow, "UART", &lv_font_montserrat_14, kMuted);
  shadeUartLabel = makeWrapped(uartRow, "S3 UART  offline", &lv_font_montserrat_14, kMuted);
  shadeNetLabel = makeWrapped(shade, "S3 network: --", &lv_font_montserrat_12, kMuted);
  lv_obj_t *autoRow = makeRow(shade);
  makeWrapped(autoRow, "Auto brightness (LDR)", &lv_font_montserrat_14, kText);
  swShadeAuto = lv_switch_create(autoRow);
  setSwitch(swShadeAuto, autoBrightnessEnabled());
  lv_obj_add_event_cb(swShadeAuto, onAutoToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  shadeBrightLabel = makeWrapped(shade, "Brightness", &lv_font_montserrat_12, kMuted);
  shadeSlider = lv_slider_create(shade);
  lv_obj_set_width(shadeSlider, LV_PCT(100));
  lv_slider_set_range(shadeSlider, 20, 255);
  lv_obj_add_event_cb(shadeSlider, onBrightSlider, LV_EVENT_VALUE_CHANGED, nullptr);

  lv_obj_t *s3WifiRow = makeRow(shade);
  shadeWifiLabel = makeWrapped(s3WifiRow, "S3 SoftAP  1", &lv_font_montserrat_14, kText);
  swShadeWifi = lv_switch_create(s3WifiRow);
  lv_obj_add_event_cb(swShadeWifi, onWifiToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *s3BleRow = makeRow(shade);
  shadeBleLabel = makeWrapped(s3BleRow, "S3 Bluetooth  1", &lv_font_montserrat_14, kText);
  swShadeBle = lv_switch_create(s3BleRow);
  lv_obj_add_event_cb(swShadeBle, onBleToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *dspWifiRow = makeRow(shade);
  shadeDspWifiLabel = makeWrapped(dspWifiRow, "DSP Wi-Fi  2", &lv_font_montserrat_14, kText);
  swShadeDspWifi = lv_switch_create(dspWifiRow);
  lv_obj_add_event_cb(swShadeDspWifi, onDspWifiToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  lv_obj_t *dspBleRow = makeRow(shade);
  shadeDspBleLabel = makeWrapped(dspBleRow, "DSP Bluetooth  2", &lv_font_montserrat_14, kText);
  swShadeDspBle = lv_switch_create(dspBleRow);
  lv_obj_add_event_cb(swShadeDspBle, onDspBleToggle, LV_EVENT_VALUE_CHANGED, nullptr);
  syncBrightnessWidgets();

  keyboard = lv_keyboard_create(root);
  lv_keyboard_set_mode(keyboard, LV_KEYBOARD_MODE_TEXT_LOWER);
  lv_obj_set_size(keyboard, kWidth, kKbH);
  lv_obj_align(keyboard, LV_ALIGN_BOTTOM_MID, 0, 0);
  lv_obj_add_flag(keyboard, LV_OBJ_FLAG_HIDDEN);
  lv_obj_add_event_cb(
      keyboard,
      [](lv_event_t *event) {
        if (lv_event_get_code(event) == LV_EVENT_READY ||
            lv_event_get_code(event) == LV_EVENT_CANCEL) {
          hideKeyboard();
        }
      },
      LV_EVENT_ALL, nullptr);

  kbToggle = lv_btn_create(root);
  lv_obj_set_size(kbToggle, kKbToggleW, kKbToggleH);
  lv_obj_set_style_radius(kbToggle, 6, 0);
  lv_obj_set_style_shadow_width(kbToggle, 0, 0);
  lv_obj_set_style_border_width(kbToggle, 0, 0);
  lv_obj_set_style_pad_all(kbToggle, 0, 0);
  lv_obj_set_style_bg_color(kbToggle, kCard, 0);
  lv_obj_set_style_bg_color(kbToggle, lv_color_hex(0x1F3A4D), LV_STATE_PRESSED);
  kbToggleLabel = makeLabel(kbToggle, LV_SYMBOL_KEYBOARD, &lv_font_montserrat_14, kText);
  lv_obj_center(kbToggleLabel);
  lv_obj_add_event_cb(kbToggle, onKbToggle, LV_EVENT_CLICKED, nullptr);
  lv_obj_add_flag(kbToggle, LV_OBJ_FLAG_HIDDEN);

  renderPage();
  playBootTone();
  ledOff();
  logHeap("ui-begin");
}

void FidokeyUi::loop(const FidokeyState &next) {
  if (state.lastStatusMs != next.lastStatusMs ||
      state.connected != next.connected ||
      state.linkLost != next.linkLost ||
      state.resetComplete != next.resetComplete ||
      state.resetCountdown != next.resetCountdown ||
      state.pending != next.pending ||
      next.notice.length())
    state = next;
  dsp = displayRadioSnapshot();
  const uint32_t now = millis();
  advanceHeapRadioTest(now);
  if (toastUntil && (int32_t)(now - toastUntil) >= 0 && toast) {
    lv_obj_add_flag(toast, LV_OBJ_FLAG_HIDDEN);
    toastUntil = 0;
  }
  updateCountdownOverlay();
  if (state.resetComplete) showResetCompleteBanner();
  if (page == Page::Settings && state.connected && builtPinCustom >= 0 &&
      builtPinCustom != (state.pinCustom ? 1 : 0) && !keyboardVisible() &&
      !touchActive()) {
    renderPage();   // switch between the Set PIN and Change PIN card
  }
  if (resetUntil && (int32_t)(now - resetUntil) >= 0) hideResetCompleteBanner();
  if (!state.notice.isEmpty()) {
    showToast(state.notice.c_str(), state.noticeErr);
    state.notice.clear();
  }

  if (page == Page::Settings && ldrDebugLabel &&
      (uint32_t)(now - lastLdrUiMs) >= 200) {
    lastLdrUiMs = now;
    refreshLdrDebug();
  }

  if (!uiBusy) refreshLiveStatus();
  lastSignature = signatureOf();
  lastUiMs = now;
  if (autoBrightnessEnabled()) syncBrightnessWidgets();
}

void FidokeyUi::showResetComplete() {
  showResetCompleteBanner();
}
