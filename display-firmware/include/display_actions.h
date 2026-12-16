#pragma once

#include <Arduino.h>

#include "display_radio.h"
#include "fidokey_link.h"

bool displayApproveRequest();
bool displayRejectRequest();
void displayReconnect();
bool displaySetWifi(bool enabled);
bool displaySetSta(bool enabled);
bool displaySetApPassword(const String &password);
bool displaySetBle(bool enabled);
bool displayScanWifi();
bool displayScanBle();
bool displayConnectBle(const String &addr);
bool displayDisconnectBle(const String &addr);
bool displayForgetBle(const String &addr);
bool displayForgetWifi(const String &ssid);
bool displayBlePair(bool accept);
bool displayBlePasskey(uint32_t passkey);
bool displayConnectWifi(const String &ssid, const String &password);
bool displayConnectWifi(const WifiJoin &join);
bool displayDisconnectWifi();
bool displayRefresh();
bool displayAddTotp(const String &name, const String &secret, const String &kind,
                    int digits, int period, uint64_t counter,
                    const String &issuer = "", const String &account = "");
bool displayDeleteTotp(int index);
bool displayTypeOtp(int index);
bool displaySetTypeEnter(bool enabled);
bool displayChangePin(const String &oldPin, const String &newPin);
bool displayUnlock(const char *pin);
bool displayLockKey();
bool displaySetPin(const String &newPin);
bool displaySetDspWifi(bool enabled);
bool displaySetDspBle(bool enabled);
bool displayDspScanWifi();
bool displayDspConnectWifi(const String &ssid, const String &password);
bool displayDspDisconnectWifi();
bool displaySetDspAp(bool enabled);
bool displaySetDspApPassword(const String &password);
