#pragma once

#include <Arduino.h>
#include <array>
#include <string.h>

// Fixed-capacity, heap-free string for the per-account fields. 30 accounts
// used to hold ~180 Arduino Strings per FidokeyState copy (4-5 copies live at
// once, re-allocated on every status frame), which ate ~28 KB of the CYD's
// ~105 KB heap and fragmented it. Copies are now plain memcpy, no malloc.
template <size_t N>
struct FixedStr {
  char buf[N] = {};
  FixedStr() = default;
  FixedStr &operator=(const char *s) { set(s); return *this; }
  FixedStr &operator=(const String &s) { set(s.c_str()); return *this; }
  void set(const char *s) {
    if (!s) s = "";
    size_t n = strnlen(s, N - 1);
    // Do not cut a UTF-8 sequence in half when the source is longer.
    if (s[n] != '\0')
      while (n > 0 && (static_cast<uint8_t>(s[n]) & 0xC0) == 0x80) --n;
    memcpy(buf, s, n);
    buf[n] = '\0';
  }
  const char *c_str() const { return buf; }
  size_t length() const { return strnlen(buf, N); }
  bool isEmpty() const { return buf[0] == '\0'; }
  void clear() { buf[0] = '\0'; }
  bool operator==(const char *s) const { return strcmp(buf, s ? s : "") == 0; }
  bool operator!=(const char *s) const { return !(*this == s); }
  template <size_t M>
  bool operator==(const FixedStr<M> &o) const { return strcmp(buf, o.buf) == 0; }
};

constexpr int kFidokeyMaxAccounts = 70;  // must match TOTP_MAX_ACCOUNTS on the S3

struct FidokeyAccount {
  // When the S3 sends only a combined "name" (no issuer/account labels) it is
  // stored in 'account'; the UI shows account as the fallback anyway.
  FixedStr<40> issuer;   // S3 caps issuer at 39 bytes
  FixedStr<48> account;  // S3 caps account/name at 47 bytes
  FixedStr<12> otp;      // up to 10 digits
  FixedStr<8> kind;      // "totp" / "hotp"
  FixedStr<8> algo;      // "SHA1" / "SHA256" / "SHA512"
  int16_t digits = 6;
  int16_t period = 30;
  int16_t idx = -1;
  // TOTP code freshness: unix second after which the code is no longer valid
  // (0 = no expiry known, e.g. HOTP). The UI blanks the code once it passes.
  int64_t otpExpireUnix = 0;
  bool used() const { return !issuer.isEmpty() || !account.isEmpty(); }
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
  // SUR-65 firmware update progress from the S3 ("OTA n"): -2 = none, 0..100 = percent,
  // 101 = installed, restarting. otaMs = time of the last OTA message.
  int otaState = -2;
  uint32_t otaMs = 0;
  uint32_t otaSeq = 0;
  int batteryPercent = -1;
  float batteryVoltage = 0.0f;
  int rssi = 0;
  int otpCount = 0;
  bool typeEnter = true;
  int pinRetries = 0;
  bool locked = false;      // S3 FIDO root locked: show the boot-unlock screen
  bool unlockWait = false;  // a browser request is waiting for the unlock
  String firmwareVersion;
  int64_t unixTime = 0;
  String ip;
  String connection;
  String time;
  String pendingText;
  uint32_t nonce = 0;
  String controllerName;
  String notice;
  // SUR-65: S3 holds up to 70 OTP accounts (otpstore partition); lists above
  // 30 arrive paged ("acc_off"/"acc_tot") and are merged here.
  std::array<FidokeyAccount, kFidokeyMaxAccounts> accounts;
  std::array<FidokeyNetwork, 5> networks;
  int networkCount = 0;
  std::array<FidokeyNetwork, 5> savedWifi;
  int savedWifiCount = 0;
  std::array<BleDevice, 12> bleDevices;
  int bleDeviceCount = 0;
  std::array<BleDevice, 8> bleBonds;
  int bleBondCount = 0;
  std::array<BleDevice, 3> blePeers;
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
  // Boot unlock: sends {"cmd":"unlock","pin":...}. The frame is built in a
  // stack buffer (no String/ArduinoJson copies) and zeroized after writing.
  bool unlock(const char *pin);
  bool lockKey();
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
