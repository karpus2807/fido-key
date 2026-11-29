# Recovery and flash notes (pre-production)

## Ports on this board

| Silk | Role | Host device |
|------|------|-------------|
| USB (UART / CH343) | Flash + serial monitor | `/dev/ttyACM0` (`1a86:55d3`) |
| **USB OTG** | Native USB — FIDO2 HID | Appears after firmware (Espressif / TinyUSB) |

## Flash (destroys app partition; erase destroys NVS secrets too)

Only after Ajay approves. Device currently has **Secure Boot off** and **flash encryption off**, so recovery via UART remains possible.

```bash
source /home/hp/Downloads/fidokey/scripts/env-idf.sh
cd /home/hp/Downloads/fidokey/firmware
idf.py -p /dev/ttyACM0 flash
# Full wipe (also deletes FIDO root/PIN in NVS):
# idf.py -p /dev/ttyACM0 erase-flash
# idf.py -p /dev/ttyACM0 flash
```

Hold **BOOT** while tapping **RESET** if the port will not connect.

## Factory implications (Phase 1 lab firmware)

- NVS holds encrypted root material tied to the PIN.
- `erase-flash` deletes credentials permanently.
- There is no secure element; a flash dump allows offline PIN guessing (see upstream `SECURITY.md`).
