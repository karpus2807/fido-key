# Hardware inventory (provisional)

Status: **chip/flash verified 2026-10-27** via `/dev/ttyACM0` (see `BOARD_INSPECT.md`).  
Board family: **ESP32-S3** CAM-style kit (camera + microSD + PSRAM per Ajay). Silk/brand still visual-confirm.

## Components

| Item | Assumed model | Verify on connect | Notes |
|------|---------------|-------------------|-------|
| MCU board | ESP32-S3 (QFN56) rev v0.2 | Module silk / USB labels | UART port seen: CH343 `1a86:55d3` → `/dev/ttyACM0` |
| Flash | **16 MB** quad | Done | Mfr `0x68` device `0x4018` |
| PSRAM | **8 MB** embedded | Done | GPIO35–37 reserved |
| Camera | OV2640 FPC | Leave disconnected in firmware | Pins reserved; do not reuse while module attached |
| microSD | On-board SDMMC 1-bit | Leave unused Phase 1 | GPIO38–40 reserved if slot remains populated |
| NFC | PN532 breakout | Board rev, I2C/SPI/HSU jumpers | Prefer **I2C** for shared bus with OLED |
| OLED | SSD1306 | Resolution (often 128×64), I2C addr (0x3C/0x3D), 3.3 V | Do not feed 5 V logic into ESP pins |
| Button | SPST momentary | — | Active-low to GND + internal pull-up |
| USB cable | Data-capable | — | Use **native USB** port for FIDO HID |

## Critical pins to never steal

| GPIO | Why |
|------|-----|
| 19, 20 | Native USB D− / D+ (FIDO HID) |
| 35, 36, 37 | OPI PSRAM |
| 26–32 | Internal flash bus (not on header anyway) |
| 0 | BOOT / download strapping — OK as UP button only with care |
| 45, 46, 3 | Strapping — avoid as primary I/O |
| 43, 44 | UART0 to USB-UART bridge (keep free for console) |
| 4–13, 15–18 | Camera DVP/SCCB when camera module is fitted |
| 38–40 | microSD SDMMC when using card slot |
| 48 | On-board WS2812 on many Freenove boards |

## Free-pin budget (camera + SD present, unused in software)

Preferred free GPIOs: **1, 2, 14, 21, 41, 42, 47** (and optionally 2 for status LED).

## Assumptions that cannot be verified yet

1. Exact flash/PSRAM SKU (N8R8 vs N16R8 vs Freenove variant).
2. Whether both USB-C ports are present and which one is native USB device.
3. PN532 default interface jumpers (I2C vs UART vs SPI).
4. OLED exact size and address.
5. Whether any on-board button already uses GPIO0 or GPIO14.

**Do not solder or jumper until the live pin map is confirmed against the board silk + this table.**
