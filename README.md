# Fidokey

DIY **ESP32-S3** security authenticator for educational / personal use:

- USB **FIDO2 / WebAuthn** (Phase 1 — in progress)
- **NFC** FIDO2 via PN532 where feasible (Phase 2)
- **TOTP** on SSD1306 + button UI (Phase 3)

Not FIDO Alliance certified. No secure element (no ATECC608B). Do not use as the only factor for high-value accounts.

## Current status

| Area | Status |
|------|--------|
| Workspace / docs | Ready |
| Candidate evaluation | Done — Phase 1 base = `itres-labs/esp32-fido2-lab` |
| ESP-IDF toolchain | Installing / to be confirmed |
| Board connected | Waiting for Ajay |
| Firmware flash | **Not started** (by design) |

See `progress/` and `docs/CANDIDATE_EVAL.md`.

## Hardware (assumed until verified)

ESP32-S3-WROOM camera board (camera + microSD + PSRAM), PN532, SSD1306, push button.

**Wiring table:** [`docs/WIRING.md`](docs/WIRING.md)

## Repo layout

```text
fidokey/
  docs/           inventory, wiring, evaluations, threat model (later)
  progress/       dated work log
  scripts/        toolchain helpers
  vendor/         cloned candidate repos (reference + Phase 1 upstream)
  firmware/       Fidokey application (created after board confirm)
```

## Phase 1 plan (when board is connected)

1. Identify ports: native USB vs USB-UART (`lsusb`, `/dev/ttyACM*`).
2. Read chip/flash/PSRAM with `esptool.py`.
3. Confirm wiring against silk (do not guess).
4. Install/export ESP-IDF 5.5.x for `esp32s3`.
5. Build Fidokey firmware derived from itres-labs.
6. Flash only after documenting erase/recovery.
7. Test register + authenticate on https://webauthn.io — enumeration alone is not success.

## Quick commands (after IDF + board)

```bash
cd /home/hp/Downloads/fidokey
source scripts/env-idf.sh          # once installed
cd firmware
idf.py set-target esp32s3
idf.py build
# flash only when Suri confirms port + recovery:
# idf.py -p /dev/ttyACM0 flash monitor
```

## License note

Fidokey application code will be documented when `firmware/` lands. Upstream `vendor/itres-labs-esp32-fido2-lab` is MIT; `vendor/FromRiga82-esp32c3` is AGPL-3.0 and is **reference-only**.
