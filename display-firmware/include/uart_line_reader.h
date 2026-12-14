#pragma once

#include <stddef.h>
#include <stdint.h>

// Bounded, self-resynchronising line assembler for the S3 UART link.
//
// - Lines are limited to kCapacity bytes. A longer line is dropped as a whole
//   and the reader skips input until the next newline (resync).
// - Control bytes (anything below 0x20 except TAB, plus 0x7F) inside a line
//   mark the line as corrupt. Bytes >= 0x80 are allowed (UTF-8 SSIDs).
// - A line has to start with one of the known frame letters, otherwise the
//   whole line is dropped (boot log noise, mid-line resync, floating RX pin).
// - poison() lets the UART driver event handler (framing/parity/overrun)
//   invalidate the line that is currently being assembled.
class UartLineReader {
 public:
  static constexpr size_t kCapacity = 8192;
  enum class Result { None, Frame, Discarded };
  enum class Reason : uint8_t { None, Oversize, Garbage, BadStart, Poisoned };

  Result push(char c) {
    if (c == '\r') return Result::None;
    if (c == '\n') {
      if (discarding_) {
        reset();
        return Result::Discarded;
      }
      if (length_ == 0) return Result::None;
      buffer_[length_] = '\0';
      length_ = 0;
      return Result::Frame;
    }
    if (discarding_) return Result::None;
    const uint8_t u = static_cast<uint8_t>(c);
    if ((u < 0x20 && u != '\t') || u == 0x7F) {
      drop(Reason::Garbage);
      return Result::None;
    }
    if (length_ == 0 && c != '{' && c != 'L' && c != 'R' && c != 'M' && c != 'C') {
      drop(Reason::BadStart);
      return Result::None;
    }
    if (length_ + 1 >= kCapacity) {
      drop(Reason::Oversize);
      return Result::None;
    }
    buffer_[length_++] = c;
    return Result::None;
  }

  const char *line() const { return buffer_; }

  // True while a partial line is buffered (used for the partial-line timeout).
  bool hasPartial() const { return length_ > 0 || discarding_; }

  // Drop whatever is buffered and skip input up to the next newline.
  void poison() { drop(Reason::Poisoned); }

  void reset() {
    length_ = 0;
    discarding_ = false;
  }

  Reason lastReason() const { return reason_; }

 private:
  void drop(Reason why) {
    length_ = 0;
    discarding_ = true;
    reason_ = why;
  }

  char buffer_[kCapacity] = {};
  size_t length_ = 0;
  bool discarding_ = false;
  Reason reason_ = Reason::None;
};
