# Board inspection — current Fidokey board

Date: **2026-10-28**  
Note: **Not a camera board.** No OV2640 / no assumption of camera GPIO reservation.

## Confirmed (live)

| Item | Value |
|------|-------|
| Chip | **ESP32-S3** (QFN56), revision **v0.2** |
| Features | Wi‑Fi, BLE, **Embedded PSRAM 8 MB** (AP_3v3) |
| Crystal | 40 MHz |
| MAC | `68:ee:8f:4b:2e:f8` |
| Flash | **16 MB** quad, 3.3 V (mfr `0x68`, device `0x4018`) |
| Secure Boot | Disabled |
| Flash encryption | Disabled |

## USB ports (both connected)

| Silk (typical) | USB ID | Host device | Use |
|----------------|--------|-------------|-----|
| **COM** / UART | `1a86:55d3` CH343 | `/dev/ttyACM1` | Flash + serial monitor |
| **USB** / native | `303a:4001` Espressif | `/dev/ttyACM0` | Native USB (FIDO HID after firmware) |

Flash with: `idf.py -p /dev/ttyACM1 flash`

## vs previous damaged CAM board

| | Old CAM board | This board |
|--|---------------|------------|
| Camera / SD silk | Yes | **No** |
| MAC | `1c:db:d4:45:9a:e8` | `68:ee:8f:4b:2e:f8` |
| Flash / PSRAM | 16 MB / 8 MB | 16 MB / 8 MB |
| UART | CH343 | CH343 |
| Native USB | USB OTG | Espressif Device `303a:4001` |

Default wiring in `WIRING.md` still applies (touch GPIO1, I2C 21/47). Without camera, those pins are free — no CAM conflict.
