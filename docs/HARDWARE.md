# Hardware

Two boards joined by a 3.3 V UART link.

| Board | Role | Chip |
|---|---|---|
| **Fidokey S3** | Authenticator, web admin, radios, OTP store | ESP32-S3 (QFN56, rev v0.2), 16 MB flash (QIO), 8 MB embedded **octal PSRAM** (80 MHz) |
| **CYD ESP32-3248S035R** | Touch UI | Classic ESP32, ST7796 SPI panel 480x320 (landscape), XPT2046 resistive touch |

The S3 has two USB connectors:

| Silk | USB ID | Host device | Use |
|---|---|---|---|
| COM / UART | `1a86:55d3` (CH343) | `/dev/ttyACM*` | Flash and serial console (UART0, 115200) |
| USB / OTG | Espressif TinyUSB | HID | FIDO2 authenticator and OTP keyboard (composite, 2 HID interfaces) |

The port numbers change when both boards and both cables are connected; check with
`ls /dev/ttyACM* /dev/ttyUSB*` and `dmesg | tail` before every flash. The display
usually appears as `/dev/ttyUSB0`.

Secure Boot and flash encryption are **not** enabled on either board.

## S3 GPIO map

All GPIOs are on the ESP32-S3. Source file in the last column.

| Peripheral | GPIO | Function | Source |
|---|---|---|---|
| Touch sensor (TTP223 type, 3-pin) | 1 | User presence, active HIGH, internal pull-down | `Kconfig.projbuild` (`FIDOKEY_UP_GPIO`, `FIDOKEY_UP_ACTIVE_HIGH`), `fido_usb_main.c` |
| Display link UART1 | 18 | S3 TX to display RX | `uart_link.c` |
| Display link UART1 | 17 | S3 RX from display TX | `uart_link.c` |
| DS3231 RTC (I2C port 0, 0x68, 100 kHz) | 21 | SDA | `ds3231.c` |
| DS3231 RTC | 47 | SCL | `ds3231.c` |
| MAX17043/44 fuel gauge (I2C port 1, 0x36 or clone 0x32) | 8 | SDA | `battery.c` |
| MAX17043/44 fuel gauge | 9 | SCL | `battery.c` |
| Battery ADC fallback | 4 | Battery voltage sense | `battery.c` |
| Charger CHRG# (optional) | 5 | Active low, pull-up | `battery.c` |
| Charger STDBY# (optional) | 6 | Active low, pull-up | `battery.c` |
| BOOT button | 0 | Factory-reset hold, see below | `factory_reset.c` |
| Native USB | 19 / 20 | D- / D+ | fixed by the chip |
| Octal PSRAM | 35, 36, 37 | Reserved | fixed by the chip |
| Console UART0 | 43 / 44 | USB-UART bridge | fixed by the board |

Do not use GPIO 0, 3, 45, 46 (strapping), 19/20, 35-37, or 43/44 for new peripherals.

`pn532_i2c.c`, `pn532_spi.c` and `pn532_hsu.c` are kept for a future genuine PN532.
They are not started at boot (`CONFIG_FIDOKEY_PN532_ENABLE` defaults to `n`). The
`HW-147C` module tried earlier is a Si512 clone and cannot do FIDO over NFC.

## Display board pin map

| Function | GPIO |
|---|---|
| TFT SPI | MISO 12, MOSI 13, SCLK 14, CS 15, DC 2, BL 27 (reset is not software-controlled) |
| XPT2046 touch | CS 33, shared SPI, IRQ 36 (polling is used, so a bad IRQ line is harmless) |
| Controller link UART1 | RX 21, TX 22 |
| RGB LED (active-low PWM) | R 4, G 16, B 17 |
| LDR (auto brightness) / speaker amp | 34 / 26 |
| BOOT button (SW1) | 0 |

The microSD pins (MISO 19, MOSI 23, SCLK 18, CS 5) are unused by the firmware.

## Link wiring

```text
S3 GPIO18 (TX)  ->  Display GPIO21 (RX)
S3 GPIO17 (RX)  <-  Display GPIO22 (TX)
S3 GND          --  Display GND
```

Do **not** connect the two 5 V rails together. There is no reset line from the S3 to the
display; the display reboots over the UART link (used after a factory reset).

## Power and battery

- LiPo to a **TP4056** charger, then a **3.3 V LDO** to the S3 3V3 rail. Do not put the
  LiPo (4.2 V) directly on 3V3, and do not feed a weak LiPo into the board 5V pin. WiFi
  current peaks cause a brownout (the firmware logs `BROWNOUT` on boot if that happens).
- **MAX17043/44** on its own I2C bus (GPIO8/9). Its CELL/JST+ pad must connect to the LiPo
  positive terminal, QSt to GND, ALT open. The 0x32 clones latch VCELL only about 300 ms
  after Quick-Start; the driver handles that.
- **DS3231** on GPIO21/47 with a CR2032 so time (and therefore TOTP) survives power loss.
  Leave SQW and 32K open.
- Touch sensor: VCC to 3V3, GND to GND, I/O to GPIO1.
- The display board is powered over its own USB or from the shared supply; share GND.

## Touch and BOOT gestures (S3)

| Gesture | Action |
|---|---|
| Short touch while a FIDO request is pending | User presence (approves) |
| Hold touch about 1.2 s | Enter or exit **OTP mode** |
| Short touch in OTP mode | Next account |
| Touch about 0.55 s in OTP mode | Type the current code over USB (Enter if enabled) |
| Hold BOOT (S3) for 10 s, starting within 5 s after firmware start | **Factory reset** (erases NVS, see below) |

Factory reset erases all NVS: FIDO PIN and credentials, OTP accounts and labels,
Wi-Fi profiles, BLE bonds and settings. The firmware image stays. A short press never
triggers it. On the first boot afterwards the display shows "Reset complete". Do not hold
BOOT during power-on or RESET, because that enters download mode.

Display SW1 (GPIO0): short press toggles display sleep; a hold of 1.5 s or more also turns the
S3 SoftAP and BLE off.
