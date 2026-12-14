#pragma once

#include <Arduino.h>
#include <array>

struct FidokeyAccount {
  String name;
  String issuer;
  String account;
  String otp;
  String kind;
  String algo;
  int digits = 6;
  int period = 30;
  int idx = -1;
  // TOTP code freshness: unix second after which `otp` is no longer valid
  // (0 = no expiry known, e.g. HOTP). The UI blanks the code once it passes.
  int64_t otpExpireUnix = 0;
};

struct FidokeyNetwork {
  String ssid;
  int rssi = 0;
  bool secure = false;
  bool enterprise = false;
  bool connected = false;
  uint8_t authmode = 0;
};

struct BleDevice {
  String name;
  String addr;
  int rssi = 0;
  bool connected = false;
};

struct WifiJoin {
  String ssid;
  String password;
  String identity;
  String username;
  String anonymous;
  uint8_t authmode = 0xFF;
  uint8_t eap = 0;
  uint8_t phase2 = 0;
  bool enterprise = false;
  bool hidden = false;
  bool validate = false;
};

struct FidokeyState {
  bool connected = false;
  bool scanning = false;
  bool usb = false;
  bool wifi = false;
  bool ble = false;
  bool bleEnabled = false;
  bool rtc = false;
  bool rtcGood = false;
  bool nfc = false;
  bool charging = false;
  bool batteryGauge = false;
  bool ap = false;
  bool station = false;
  bool staOn = false;
  bool staEnabled = true;
  bool bleAdv = false;
  bool bleScanning = false;
  int bleCount = 0;
  bool blePairPending = false;
  uint32_t blePairPasskey = 0;
  String blePairMode;
  String blePairAddr;
  String blePairName;
  int apClients = 0;
  String staSsid;
  String staIp;
  String staGateway;
  String apSsid;
  String apIp;
  bool pending = false;
  bool pinSet = false;
  bool noticeErr = false;
  bool resetComplete = false;
  bool pinCustom = false;
  int resetCountdown = -1;   // -1 hidden, 10..1 seconds left, 0 = release BOOT
  int batteryPercent = -1;
  float batteryVoltage = 0.0f;
  int rssi = 0;
  int otpCount = 0;
  bool typeEnter = true;
  int pinRetries = 0;
  String firmwareVersion;
  int64_t unixTime = 0;
  String ip;
  String connection;
  String time;
  String pendingText;
  uint32_t nonce = 0;
  String controllerName;
  String notice;
  std::array<FidokeyAccount, 30> accounts;
  std::array<FidokeyNetwork, 5> networks;
  int networkCount = 0;
  std::array<FidokeyNetwork, 5> savedWifi;
  int savedWifiCount = 0;
  std::array<BleDevice, 12> bleDevices;
  int bleDeviceCount = 0;
  std::array<BleDevice, 8> bleBonds;
  int bleBondCount = 0;
  std::array<BleDevice, 2> blePeers;
  int blePeerCount = 0;
  uint32_t lastStatusMs = 0;
  uint32_t lastCdMs = 0;       // last reset-countdown frame (freshness)

  // ---- link / module presence (what the S3 actually reported) ----
  bool linkLost = false;       // link was up and then timed out
  bool bleReported = false;    // S3 sent the BLE fields
  bool netReported = false;    // S3 sent a "net" object (Wi-Fi present)
  bool batReported = false;    // S3 sent a "bat" object
  bool batteryPresent = false; // "bat.present" (falls back to a valid pct)
  bool rtcReported = false;    // S3 sent the "rtc" flag
  bool sntpReported = false;   // S3 sent the "sntp" flag
  bool sntp = false;           // SNTP time sync flag
  bool ateccReported = false;  // S3 sent an "atecc" field (secure element)
  bool ateccPresent = false;
  bool ateccLocked = false;
};

// Receive-path counters for debugging (read from the UI/serial only).
struct FidokeyLinkStats {
  uint32_t framesOk = 0;        // frames accepted
  uint32_t framesDropped = 0;   // frames discarded for any reason
  uint32_t oversize = 0;        // line longer than the buffer
  uint32_t garbage = 0;         // control bytes / bad first byte / partial timeout
  uint32_t parseErrors = 0;     // JSON or frame content rejected
  uint32_t overruns = 0;        // UART FIFO overflow / ring buffer full
  uint32_t framingErrors = 0;   // framing / parity / break
  uint32_t linkTimeouts = 0;    // times the link was declared dead
  uint32_t txFailures = 0;      // commands that could not be queued
};

// The S3 sends a status frame at least every 750 ms (heartbeat in
// update_display_status()). The link is declared dead after 4 missed beats.
constexpr uint32_t kLinkTimeoutMs = 3000;
// The S3 re-sends the factory-reset countdown every 500 ms.
constexpr uint32_t kCountdownStaleMs = 2000;

class FidokeyLink {
 public:
  bool begin();
  void loop();
  void reconnect();
  bool approve();
  bool reject();
  bool refresh();
  bool setWifi(bool enabled);
  bool setSta(bool enabled);
  bool setApPassword(const String &password);
  bool setBle(bool enabled);
  bool scanWifi();
  bool scanBle();
  bool connectBle(const String &addr);
  bool disconnectBle(const String &addr);
  bool forgetBle(const String &addr);
  bool blePair(bool accept);
  bool blePasskey(uint32_t passkey);
  bool connectWifi(const String &ssid, const String &password);
  bool connectWifi(const WifiJoin &join);
  bool forgetWifi(const String &ssid);
  bool disconnectWifi();
  bool addTotp(const String &name, const String &secret, const String &kind,
               int digits, int period, uint64_t counter,
               const String &issuer = "", const String &account = "");
  bool deleteTotp(int index);
  bool typeOtp(int index);
  bool setTypeEnter(bool enabled);
  bool changePin(const String &oldPin, const String &newPin);
  bool sendReady();
  bool setPin(const String &newPin);
  bool takeResetComplete();
  bool connected() const;
  bool hasPending() const;
  FidokeyState snapshot() const;
  // Copy-assigns into an existing object (reuses its String buffers instead of
  // building a fresh FidokeyState on every change). False if the lock timed out.
  bool snapshotInto(FidokeyState &out) const;
  FidokeyLinkStats stats() const;
  uint32_t statusRev() const;
  // Receive path: reads and dispatches at most maxFrames frames. Runs in the
  // dedicated "fkrx" task; loop() only calls it if that task failed to start.
  void pumpRx(size_t maxBytes, int maxFrames, uint32_t waitTicks);

 private:
  bool handleJson(const char *json);
  bool sendCommand(const char *command);
  bool command(const char *name, bool enabled);
};
