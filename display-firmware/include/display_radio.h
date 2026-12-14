#pragma once

#include <Arduino.h>
#include <array>

struct DisplayNetwork {
  String ssid;
  int rssi = 0;
  bool secure = false;
  bool enterprise = false;
  uint8_t authmode = 0;
};

struct DisplayRadioState {
  bool wifiEnabled = false;
  bool wifiConnected = false;
  bool wifiConnecting = false;
  bool scanning = false;
  bool apEnabled = false;
  bool apPassSet = false;
  bool bleEnabled = false;
  bool bleAdvertising = false;
  bool bleConnected = false;
  bool lowHeap = false;
  bool exclusive = false;
  int rssi = 0;
  int apClients = 0;
  int networkCount = 0;
  String ip;
  String ssid;
  String gateway;
  String apSsid;
  String apIp;
  String status;
  String lastError;
  std::array<DisplayNetwork, 8> networks;
};

void displayRadioBegin();
void displayRadioLoop();
bool displayRadioSetWifi(bool enabled);
bool displayRadioSetBle(bool enabled);
bool displayRadioScanWifi();
bool displayRadioConnectWifi(const String &ssid, const String &password);
bool displayRadioDisconnectWifi();
bool displayRadioSetAp(bool enabled);
bool displayRadioSetApPassword(const String &password);
bool displayRadioWifiEnabled();
bool displayRadioBleEnabled();
DisplayRadioState displayRadioSnapshot();
