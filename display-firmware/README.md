# Fidokey display firmware

PlatformIO/Arduino firmware for the **CYD ESP32-3248S035R** (classic ESP32, ST7796 480x320 landscape panel, XPT2046 resistive touch).
It is a thin LVGL front end for the Fidokey ESP32-S3: all logic, secrets and codes stay on the S3, and the two talk
over a UART link ([`../docs/DISPLAY_LINK.md`](../docs/DISPLAY_LINK.md)).

## UI

Five pages on a bottom tab bar, plus a pull-down quick-settings shade:

| Page | Content |
|---|---|
| **Home** | Link, USB, Wi-Fi, BLE, RTC and battery status; pending FIDO request with **Approve** / **Reject** (bound to the request nonce) |
| **Radio** | S3 radios: SoftAP switch and password, Wi-Fi scan and connect (personal and enterprise PEAP/TTLS), saved networks, BLE scan, pair, bonds, "S3 network details" with IPs |
| **DSP** | The display board's own Wi-Fi and BLE radios (separate from the S3's) |
| **Codes** | Account list with live TOTP/HOTP codes. Tap an account to open the detail view (full name, kind, digits, period, code) and type its code over the S3 USB keyboard. Add account form (name, issuer, secret, HOTP switch), delete (tap twice), "Type Enter after the code" switch |
| **Settings** | Brightness, auto brightness from the LDR, FIDO PIN set or change |

Also: boot animation and chime, RGB LED events driven by the S3 (`LED r g b` frames), battery percentage in the status bar, and a factory-reset countdown and
"Reset complete" confirmation shown when the S3 wipes itself.

Controls: **SW1 (GPIO0)** short press toggles display sleep; a hold of 1.5 s or longer also turns the S3 SoftAP and BLE off. The display wakes for a pending FIDO request.

Account names show as `issuer · account` and wrap up to 3 lines. A legacy account that was saved before full labels existed only has a 15-character name and must be renamed
in web admin ([`../docs/OTP.md`](../docs/OTP.md)).

## Memory and performance notes

- Codes are not recomputed on the display. The S3 sends the account list and codes only when the 30 s window rolls, a label changes or a refresh is requested; a light
  status goes every 750 ms.
- Rows are built once and updated in place, the detail overlay is created once and reused, and the state snapshot is copied only when the status revision changes.
- LVGL draw buffers are 2 x 20 lines allocated from the heap. DMA is not used because TFT_eSPI 2.4.61 `initDMA()` aborts when the SPI bus is shared with touch.
- The UI runs on a dedicated 24 KB task (`fkloop`), because the default Arduino loop stack is too small for 30 accounts plus LVGL.
- Serial prints `[PERF]` lines (frame rate, flush time, free heap, LVGL usage). Free heap is about 107 KB on a recent build.

## Wiring and pins

| Function | GPIO |
|---|---|
| TFT SPI | MISO 12, MOSI 13, SCLK 14, CS 15, DC 2, BL 27 (reset not controlled) |
| XPT2046 touch | CS 33, IRQ 36 (shared SPI; touch is polled) |
| S3 link UART1 | RX 21, TX 22 at 115200 |
| RGB LED (active-low PWM) | R 4, G 16, B 17 |
| LDR / speaker amplifier | 34 / 26 |

Connect display TX (22) to S3 RX (GPIO17), display RX (21) to S3 TX (GPIO18), and join GND. Never join the 5 V rails.
See [`../docs/HARDWARE.md`](../docs/HARDWARE.md).

## Build and flash

```bash
cd display-firmware
pio run                                          # build (env esp32dev)
pio device list                                  # confirm the port
pio run -t upload --upload-port /dev/ttyUSB0     # flash the display only
pio device monitor -b 115200
```

Libraries (pinned in `platformio.ini`): LVGL 8.3.3, TFT_eSPI 2.4.61, ArduinoJson 7. Platform: `espressif32@3.5.0` with the `huge_app` partition table.
If the board will not enter the bootloader, hold BOOT, tap RESET, release BOOT. Check that `/dev/ttyUSB0` is the display and not another serial device before uploading.
Build output goes to `.pio/` (ignored).

Host test for the line reader:

```bash
g++ -std=c++17 -Iinclude tests/test_uart_line_reader.cpp -o /tmp/ulr && /tmp/ulr
```

## Layout

```text
src/main.cpp           setup, LVGL driver glue, SW1 handling, main task
src/fidokey_link.cpp   UART link: parse status frames, send commands
src/fidokey_ui.cpp     LVGL pages, overlays, keyboard
src/display_radio.cpp  the display's own Wi-Fi and BLE
src/hardware.cpp       backlight, LED, LDR, speaker, touch
include/lv_conf.h      LVGL configuration
include/uart_line_reader.h  bounded line framing (8 KB)
```

## Limits

- Targets this CYD revision. RGB LED and other pin assignments vary between clones; check continuity before assuming them.
- The microSD slot and its pins are unused. The firmware stores nothing on the card and nothing persistent at all: Wi-Fi passwords, OTP secrets and PINs are held in RAM only while being sent.
- There is no offline approval: without the S3 link the display cannot approve anything.
- SW1 is the BOOT button, not a power switch.
