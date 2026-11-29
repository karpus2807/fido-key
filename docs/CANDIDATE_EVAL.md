# Phase 1 — FIDO2 candidate evaluation

Evaluated on **2026-10-27**. Sources cloned under `vendor/` (shallow). Native host tests run where available. **No firmware was flashed.**

## Summary decision

| Criterion | FromRiga82/esp32c3 | itres-labs/esp32-fido2-lab |
|-----------|--------------------|----------------------------|
| Actual chip target | ESP32-S3 (repo name is misleading) | ESP32-S3 |
| Framework | ESP-IDF + TinyUSB | ESP-IDF + `esp_tinyusb` 2.3.0 |
| CTAP | CTAP 2.1 + CTAP1/U2F (via pico-keys) | CTAP2 only |
| USB HID FIDO | Yes (composite HID + CCID) | Yes (HID only) |
| Resident keys | Claimed yes | No (`rk:false` only) |
| PIN/UV | Yes | PIN Protocol 1 |
| User presence | BOOT GPIO0 | Board Kconfig (AtomS3U GPIO41) |
| NFC transport | Management tags only; no PN532 | None |
| TOTP/OATH | In progress | None |
| License | **AGPL-3.0** | **MIT** |
| Host tests | Not present as native suite | **PASS** (`tests/run_native.sh`) |
| Validated HW | README claims ESP32-S3 | M5Stack AtomS3U (WebAuthn + OpenSSH) |
| Complexity | High (OpenPGP + FIDO + OTP) | Focused CTAP2 lab stack |

**Chosen Phase 1 base: `itres-labs/esp32-fido2-lab` (v0.3.0-lab)**

Reasons:
1. MIT license fits an educational personal project without AGPL copyleft on our additions.
2. Native regression tests passed on this machine.
3. Clear modular sources (`ctaphid`, `fido_engine`, PIN, crypto) match our planned module layout.
4. Honest lab/security documentation; no overstated certification claims.
5. Smaller surface for adding OLED / button / TOTP alongside USB FIDO2.

**Kept as reference only: `FromRiga82/esp32c3`**

Use for CTAP 2.1 feature comparison, pico-keys patterns, and future OATH ideas. Do **not** vendor-copy AGPL code into fidokey MIT sources without an explicit license decision.

## Candidate A — FromRiga82/esp32c3

- Remote: https://github.com/FromRiga82/esp32c3  
- Inspected commit: `e1aeb1d2d387783b2c9fec79c6a6403f54ffed9f`  
- Upstream lineage: Escape2snap / polhenarejos pico-keys-sdk style project  
- README clone URL still points at `Escape2snap/esp32-fido2`  
- Target: `idf.py set-target esp32s3` required; TinyUSB HID + CCID  
- Flash defaults: 16 MB QIO; PSRAM noted unused  
- User presence: BOOT button GPIO0  
- Incomplete vs our plan: no PN532 NFC transport; OATH marked in progress  
- Dependency friction: manual `tinycbor` clone; `esp_tinyusb` pinned `<2.0`  
- Stars/forks: effectively none — treat as unproven third-party snapshot

## Candidate B — itres-labs/esp32-fido2-lab

- Remote: https://github.com/itres-labs/esp32-fido2-lab  
- Inspected commit: `7489d3a2c7780c6c973707dafc179ecffb313b51`  
- Version: `0.3.0-lab`  
- Target: `esp32s3`; `esp_tinyusb==2.3.0`; IDF lock notes `5.5.0`  
- Validated flows (upstream claim, AtomS3U): Chromium WebAuthn register/auth; OpenSSH `ecdsa-sk`  
- Explicit gaps: no resident credentials, no CTAP1, no NFC, no Secure Boot/flash encryption, no secure element  
- Board Kconfig: AtomS3U / LILYGO / Waveshare — **we will add a Fidokey CAM-board profile**  
- Native tests on this host (2026-10-27): all PASS (engine, CTAPHID, channels, SSH probe, credProtect)

## What we will adapt for Fidokey Phase 1

1. Add board profile for ESP32-S3-WROOM camera board (button on a free GPIO, not camera/USB pins).
2. Keep Wi-Fi/BT disabled.
3. Build/flash only after USB device path and recovery procedure are confirmed with the physical board.
4. Treat WebAuthn.io success (register **and** assert) as the only “FIDO2 works” bar — not mere USB enumeration.
