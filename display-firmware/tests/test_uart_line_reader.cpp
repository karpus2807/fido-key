#include "uart_line_reader.h"

#include <cassert>
#include <string>
#include <vector>

static void feed(UartLineReader &reader, const std::string &input,
                 std::vector<std::string> &frames, int &discarded) {
  for (char c : input) {
    const auto result = reader.push(c);
    if (result == UartLineReader::Result::Frame) frames.emplace_back(reader.line());
    if (result == UartLineReader::Result::Discarded) ++discarded;
  }
}

int main() {
  UartLineReader reader;
  std::vector<std::string> frames;
  int discarded = 0;
  const std::string nested =
      R"({"usb":true,"bat":{"pct":65},"networks":[{"ssid":"a{b}"}]})";
  feed(reader, nested + "\r\n{}\n", frames, discarded);
  assert(frames.size() == 2 && frames[0] == nested && frames[1] == "{}");

  feed(reader, "partial{\"bat\":{}}\n{\"usb\":false}\n", frames, discarded);
  assert(discarded == 1 && frames.back() == R"({"usb":false})");

  feed(reader, "{" + std::string(UartLineReader::kCapacity, 'x') +
                   "}\n{\"ok\":true}\n", frames, discarded);
  assert(discarded == 2 && frames.back() == R"({"ok":true})");

  feed(reader, "RST FIDOKEY/DISP-REBOOT/A3F91C70\nMSG Reset complete\nCD 7\nxyz\n", frames, discarded);
  assert(frames[frames.size() - 3] == "RST FIDOKEY/DISP-REBOOT/A3F91C70");
  assert(frames[frames.size() - 2] == "MSG Reset complete");
  assert(frames.back() == "CD 7" && discarded == 3);
}
