#include "display_radio.h"

#include <BLEAdvertising.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <Preferences.h>
#include <WiFi.h>
#include <esp_bt.h>

namespace {
constexpr uint32_t kMinSafeHeap = 40 * 1024;
constexpr uint32_t kHeadroomHeap = 48 * 1024;
// Bluedroid + advertising takes ~90 KB on this board (measured SUR-60: 129 KB
// free -> 38 KB). Below this the old code crashed (abort) or starved the UI's
// status parser, so refuse cleanly instead.
constexpr uint32_t kBleStartHeap = 140 * 1024;
constexpr const char *kBleName = "Fidokey-DSP";

Preferences prefs;
DisplayRadioState radio;

class DspBleServerCb : public BLEServerCallbacks {
  void onConnect(BLEServer *) override { radio.bleConnected = true; }
  void onDisconnect(BLEServer *server) override {
    radio.bleConnected = server && server->getConnectedCount() > 0;
    if (radio.bleEnabled) {
      radio.bleAdvertising = true;
      BLEAdvertising *adv = BLEDevice::getAdvertising();
      if (adv) adv->start();
    } else {
      radio.bleAdvertising = false;
    }
  }
} dspBleCb;
String savedSsid;
String savedPass;
String savedApSsid;
String savedApPass;
bool wifiStarted = false;
bool staWanted = false;
bool apWanted = false;
bool bleStarted = false;
uint32_t lastStatusMs = 0;
uint32_t scanStartedMs = 0;

void setError(const char *message);
void logHeap(const char *tag);
bool heapLooksSafe(bool alreadyOn);

void persistFlags() {
  if (!prefs.begin("fidokey", false)) return;
  prefs.putBool("dsp_wf", radio.wifiEnabled);
  prefs.putBool("dsp_bt", radio.bleEnabled);
  prefs.end();
}

void persistCredentials() {
  if (!prefs.begin("fidokey", false)) return;
  prefs.putString("dsp_ssid", savedSsid);
  prefs.putString("dsp_pw", savedPass);
  prefs.end();
}

void persistAp() {
  if (!prefs.begin("fidokey", false)) return;
  prefs.putBool("dsp_ap", apWanted);
  prefs.putString("dsp_ap_ssid", savedApSsid);
  prefs.putString("dsp_ap_pw", savedApPass);
  prefs.end();
}

void defaultApSsid() {
  if (savedApSsid.length()) return;
  uint8_t mac[6] = {0};
  WiFi.macAddress(mac);
  char name[20];
  snprintf(name, sizeof(name), "Fidokey-DSP-%02X%02X", mac[4], mac[5]);
  savedApSsid = name;
}

void refreshApStatus() {
  radio.apEnabled = apWanted && wifiStarted;
  radio.apPassSet = savedApPass.length() >= 8;
  radio.apSsid = savedApSsid;
  if (radio.apEnabled) {
    radio.apIp = WiFi.softAPIP().toString();
    radio.apClients = WiFi.softAPgetStationNum();
  } else {
    radio.apIp = "";
    radio.apClients = 0;
  }
}

bool applyWifiMode() {
  if (radio.bleEnabled && (staWanted || apWanted)) {
    setError("Turn display Bluetooth off first (heap)");
    radio.exclusive = true;
    radio.lowHeap = true;
    return false;
  }
  if (!staWanted && !apWanted) {
    if (wifiStarted) {
      WiFi.scanDelete();
      WiFi.softAPdisconnect(true);
      WiFi.disconnect(true);
      WiFi.mode(WIFI_OFF);
      wifiStarted = false;
    }
    radio.wifiEnabled = false;
    radio.apEnabled = false;
    radio.wifiConnected = false;
    radio.wifiConnecting = false;
    radio.scanning = false;
    radio.rssi = 0;
    radio.ip = "";
    radio.ssid = "";
    radio.gateway = "";
    radio.apIp = "";
    radio.apClients = 0;
    radio.status = "Display Wi-Fi off";
    refreshApStatus();
    return true;
  }
  if (!heapLooksSafe(wifiStarted)) {
    setError("Low heap — display Wi-Fi not started");
    return false;
  }
  if (apWanted && savedApPass.length() < 8) {
    setError("Set a SoftAP password first");
    return false;
  }
  WiFi.persistent(false);
  const wifi_mode_t mode = (staWanted && apWanted) ? WIFI_AP_STA
                         : (apWanted ? WIFI_AP : WIFI_STA);
  WiFi.mode(mode);
  if (staWanted) WiFi.setAutoReconnect(true);
  if (apWanted) {
    defaultApSsid();
    // Distinct from the S3 SoftAP default subnet.
    IPAddress ip(192, 168, 5, 1), gw(192, 168, 5, 1), mask(255, 255, 255, 0);
    WiFi.softAPConfig(ip, gw, mask);
    if (!WiFi.softAP(savedApSsid.c_str(), savedApPass.c_str())) {
      setError("Display SoftAP start failed");
      return false;
    }
  } else {
    WiFi.softAPdisconnect(true);
  }
  wifiStarted = true;
  radio.wifiEnabled = staWanted;
  radio.apEnabled = apWanted;
  if (staWanted && apWanted) radio.status = "Display STA+SoftAP on";
  else if (apWanted) radio.status = "Display SoftAP on";
  else radio.status = "Display Wi-Fi on (STA)";
  setError("");
  refreshApStatus();
  logHeap("dsp-wifi-mode");
  if (ESP.getFreeHeap() < kMinSafeHeap || ESP.getMinFreeHeap() < kMinSafeHeap) {
    staWanted = false;
    apWanted = false;
    applyWifiMode();
    setError("Low heap after Wi-Fi start — turned off");
    radio.lowHeap = true;
    radio.exclusive = radio.bleEnabled;
    logHeap("dsp-wifi-reverted");
    return false;
  }
  return true;
}

void setError(const char *message) {
  radio.lastError = message ? message : "";
  if (message && message[0]) Serial.printf("[DSP] %s\n", message);
}

void logHeap(const char *tag) {
  Serial.printf("[HEAP] %s free=%u min=%u\n", tag,
                static_cast<unsigned>(ESP.getFreeHeap()),
                static_cast<unsigned>(ESP.getMinFreeHeap()));
}

bool heapLooksSafe(bool alreadyOn) {
  const uint32_t freeHeap = ESP.getFreeHeap();
  const uint32_t minHeap = ESP.getMinFreeHeap();
  if (minHeap < kMinSafeHeap || freeHeap < kMinSafeHeap) {
    radio.lowHeap = true;
    return false;
  }
  if (!alreadyOn && freeHeap < kHeadroomHeap) {
    radio.lowHeap = true;
    return false;
  }
  return true;
}

// main.cpp released the classic-BT memory at boot, so the controller must run
// in BLE-only mode. Arduino's btStart() would ask for dual mode; bring the
// controller up here first so btStart() finds it already enabled.
bool bleControllerUp() {
  esp_bt_controller_status_t st = esp_bt_controller_get_status();
  if (st == ESP_BT_CONTROLLER_STATUS_ENABLED) return true;
  if (st == ESP_BT_CONTROLLER_STATUS_IDLE) {
    esp_bt_controller_config_t cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    cfg.mode = ESP_BT_MODE_BLE;
    const esp_err_t rc = esp_bt_controller_init(&cfg);
    if (rc != ESP_OK) {
      Serial.printf("[DSP] BT controller init failed: %s\n", esp_err_to_name(rc));
      return false;
    }
    const uint32_t t0 = millis();
    while (esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE &&
           (uint32_t)(millis() - t0) < 500)
      delay(1);
    st = esp_bt_controller_get_status();
  }
  if (st == ESP_BT_CONTROLLER_STATUS_INITED) {
    const esp_err_t rc = esp_bt_controller_enable(ESP_BT_MODE_BLE);
    if (rc != ESP_OK) {
      Serial.printf("[DSP] BT controller enable failed: %s\n", esp_err_to_name(rc));
      return false;
    }
  }
  return esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_ENABLED;
}

void stopBleStack() {
  if (bleStarted) {
    BLEAdvertising *advertising = BLEDevice::getAdvertising();
    if (advertising) advertising->stop();
    // deinit(false) keeps controller memory so BLE can be turned back on.
    // Do not call esp_bt_controller_mem_release — that is irreversible.
    BLEDevice::deinit(false);
    bleStarted = false;
  }
  radio.bleEnabled = false;
  radio.bleAdvertising = false;
  radio.bleConnected = false;
  if (!radio.wifiEnabled) radio.status = "Display radios off";
}

bool startBleStack() {
  if (radio.wifiEnabled || radio.apEnabled) {
    setError("Turn display Wi-Fi off first (heap)");
    radio.exclusive = true;
    radio.lowHeap = true;
    return false;
  }
  if (!heapLooksSafe(bleStarted)) {
    setError("Low heap — display Bluetooth not started");
    return false;
  }
  if (!bleStarted && ESP.getFreeHeap() < kBleStartHeap) {
    setError("Display BT needs more RAM; use S3 Bluetooth");
    radio.lowHeap = true;
    logHeap("dsp-ble-refused");
    return false;
  }
  if (!bleStarted) {
    if (!bleControllerUp()) {
      setError("Display Bluetooth controller failed");
      return false;
    }
    // Arduino 1.0.6 BLEDevice::init returns void.
    BLEDevice::init(kBleName);
    bleStarted = true;
    BLEServer *server = BLEDevice::createServer();
    if (server) server->setCallbacks(&dspBleCb);
  }
  BLEAdvertising *advertising = BLEDevice::getAdvertising();
  if (!advertising) {
    BLEDevice::deinit(false);
    bleStarted = false;
    setError("Display Bluetooth advertising failed");
    return false;
  }
  advertising->setScanResponse(false);
  advertising->setMinPreferred(0x06);
  advertising->start();
  radio.bleEnabled = true;
  radio.bleAdvertising = true;
  setError("");
  logHeap("dsp-ble-on");
  if (ESP.getFreeHeap() < kMinSafeHeap || ESP.getMinFreeHeap() < kMinSafeHeap) {
    stopBleStack();
    setError("Low heap after Bluetooth start — turned off");
    radio.lowHeap = true;
    radio.exclusive = radio.wifiEnabled;
    logHeap("dsp-ble-reverted");
    return false;
  }
  return true;
}

void refreshWifiStatus() {
  if (!radio.wifiEnabled && !radio.apEnabled) return;
  if (!radio.wifiEnabled) {
    refreshApStatus();
    if (radio.apEnabled)
      radio.status = "AP " + radio.apSsid + "  " + radio.apIp;
    return;
  }
  const wl_status_t st = WiFi.status();
  if (st == WL_CONNECTED) {
    radio.wifiConnected = true;
    radio.wifiConnecting = false;
    radio.rssi = WiFi.RSSI();
    radio.ip = WiFi.localIP().toString();
    radio.gateway = WiFi.gatewayIP().toString();
    radio.ssid = WiFi.SSID();
    radio.status = "STA " + radio.ssid + "  " + radio.ip;
    refreshApStatus();
    if (radio.apEnabled) {
      radio.status += "  |  AP " + radio.apSsid + "  " + radio.apIp;
    }
  } else if (radio.wifiConnecting) {
    radio.wifiConnected = false;
    if (st == WL_CONNECT_FAILED || st == WL_NO_SSID_AVAIL || st == WL_CONNECTION_LOST) {
      radio.wifiConnecting = false;
      radio.status = "Display Wi-Fi connect failed";
    } else {
      radio.status = "Connecting...";
    }
  } else if (!radio.scanning) {
    radio.wifiConnected = false;
    if (staWanted) {
      radio.ip = "";
      radio.gateway = "";
    }
    refreshApStatus();
    if (radio.apEnabled && !staWanted)
      radio.status = "AP " + radio.apSsid + "  " + radio.apIp;
    else if (radio.apEnabled)
      radio.status = "Display Wi-Fi on (not connected)  |  AP " + radio.apSsid;
    else
      radio.status = "Display Wi-Fi on (not connected)";
  }
}

void collectScanResults() {
  const int count = WiFi.scanComplete();
  if (count < 0) return;
  radio.scanning = false;
  radio.networkCount = 0;
  radio.networks = {};
  for (int i = 0; i < count && radio.networkCount < (int)radio.networks.size(); i++) {
    radio.networks[radio.networkCount].ssid = WiFi.SSID(i);
    radio.networks[radio.networkCount].rssi = WiFi.RSSI(i);
    const uint8_t auth = static_cast<uint8_t>(WiFi.encryptionType(i));
    radio.networks[radio.networkCount].authmode = auth;
    radio.networks[radio.networkCount].secure = auth != WIFI_AUTH_OPEN;
    radio.networks[radio.networkCount].enterprise = auth == WIFI_AUTH_WPA2_ENTERPRISE;
    radio.networkCount++;
  }
  WiFi.scanDelete();
  if (radio.networkCount == 0) radio.status = "No networks found";
  else radio.status = String(radio.networkCount) + " networks found";
  logHeap("dsp-scan-done");
}
}  // namespace

void displayRadioBegin() {
  radio = DisplayRadioState{};
  radio.status = "Display radios off";
  WiFi.persistent(false);
  WiFi.mode(WIFI_OFF);
  if (prefs.begin("fidokey", true)) {
    const bool wantWifi = prefs.getBool("dsp_wf", false);
    const bool wantBle = prefs.getBool("dsp_bt", false);
    savedSsid = prefs.getString("dsp_ssid", "");
    savedPass = prefs.getString("dsp_pw", "");
    savedApSsid = prefs.getString("dsp_ap_ssid", "");
    savedApPass = prefs.getString("dsp_ap_pw", "");
    const bool wantAp = prefs.getBool("dsp_ap", false);
    prefs.end();
    defaultApSsid();
    radio.apPassSet = savedApPass.length() >= 8;
    radio.apSsid = savedApSsid;
    Serial.printf("[RADIO] prefs dsp_wf=%d dsp_bt=%d dsp_ap=%d\n", wantWifi ? 1 : 0,
                  wantBle ? 1 : 0, wantAp ? 1 : 0);
    if (wantWifi) {
      if (displayRadioSetWifi(true) && savedSsid.length()) {
        displayRadioConnectWifi(savedSsid, savedPass);
      }
    }
    if (wantAp) displayRadioSetAp(true);
    if (wantBle) displayRadioSetBle(true);
  }
}

void displayRadioLoop() {
  if (radio.scanning) {
    const int count = WiFi.scanComplete();
    if (count >= 0) collectScanResults();
    else if (millis() - scanStartedMs > 8000) {
      radio.scanning = false;
      WiFi.scanDelete();
      radio.status = "Scan timed out";
    }
  }
  if ((millis() - lastStatusMs) >= 500) {
    lastStatusMs = millis();
    refreshWifiStatus();
  }
}

bool displayRadioSetWifi(bool enabled) {
  staWanted = enabled;
  if (!applyWifiMode()) {
    persistFlags();
    persistAp();
    return false;
  }
  persistFlags();
  persistAp();
  if (!enabled) logHeap("dsp-wifi-off");
  return true;
}

bool displayRadioSetAp(bool enabled) {
  if (enabled && savedApPass.length() < 8) {
    setError("Set a SoftAP password first");
    return false;
  }
  apWanted = enabled;
  if (!applyWifiMode()) {
    persistAp();
    return false;
  }
  persistAp();
  return true;
}

bool displayRadioSetApPassword(const String &password) {
  if (password.length() < 8 || password.length() > 64) {
    setError("SoftAP password must be 8–64 characters");
    return false;
  }
  defaultApSsid();
  savedApPass = password;
  persistAp();
  radio.apPassSet = true;
  setError("");
  if (apWanted && !applyWifiMode()) return false;
  Serial.println("[DSP] SoftAP password updated");
  return true;
}

bool displayRadioSetBle(bool enabled) {
  if (enabled) {
    if (radio.bleEnabled && bleStarted) return true;
    if (!startBleStack()) {
      persistFlags();
      return false;
    }
    persistFlags();
    return true;
  }
  stopBleStack();
  persistFlags();
  logHeap("dsp-ble-off");
  return true;
}

bool displayRadioScanWifi() {
  if (!radio.wifiEnabled && !radio.apEnabled && !displayRadioSetWifi(true)) return false;
  if (apWanted && !staWanted) {
    WiFi.mode(WIFI_AP_STA);
  }
  radio.scanning = true;
  radio.status = "Scanning Wi-Fi...";
  scanStartedMs = millis();
  const int result = WiFi.scanNetworks(true, true);
  if (result == WIFI_SCAN_FAILED) {
    radio.scanning = false;
    setError("Display Wi-Fi scan failed");
    return false;
  }
  return true;
}

bool displayRadioConnectWifi(const String &ssid, const String &password) {
  if (ssid.isEmpty() || ssid.length() > 32 || password.length() > 64) {
    setError("Invalid SSID or password");
    return false;
  }
  if (!radio.wifiEnabled && !displayRadioSetWifi(true)) return false;
  savedSsid = ssid;
  savedPass = password;
  persistCredentials();
  radio.wifiConnecting = true;
  radio.wifiConnected = false;
  radio.status = "Connecting...";
  // SSID is logged, the password is never printed.
  Serial.printf("[DSP] Connecting to saved network (ssid_len=%u)\n", static_cast<unsigned>(ssid.length()));
  WiFi.disconnect(false);
  WiFi.begin(ssid.c_str(), password.c_str());
  return true;
}

bool displayRadioDisconnectWifi() {
  if (!wifiStarted) return true;
  WiFi.disconnect(true);
  radio.wifiConnected = false;
  radio.wifiConnecting = false;
  radio.ip = "";
  radio.gateway = "";
  radio.ssid = "";
  radio.status = "Display Wi-Fi disconnected";
  refreshApStatus();
  return true;
}

bool displayRadioWifiEnabled() { return radio.wifiEnabled; }
bool displayRadioBleEnabled() { return radio.bleEnabled; }

DisplayRadioState displayRadioSnapshot() { return radio; }
