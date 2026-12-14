#pragma once

#include <Arduino.h>

#include "fidokey_link.h"

class FidokeyUi {
 public:
  void begin();
  void loop(const FidokeyState &state);
  void showResetComplete();

 private:
  uint32_t lastSignature_ = 0;
};
