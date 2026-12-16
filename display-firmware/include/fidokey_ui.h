#pragma once

#include <Arduino.h>

#include "fidokey_link.h"

class FidokeyUi {
 public:
  void begin();
  void loop(const FidokeyState &state);
  void showResetComplete();
  void onSleep();   // SUR-62: hide any revealed password/PIN fields

 private:
  uint32_t lastSignature_ = 0;
};
