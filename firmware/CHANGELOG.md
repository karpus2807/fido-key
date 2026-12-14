# Changelog

Newest first. Versions are the firmware banner (`fw` in the status frame, currently `0.7`).

## 2026-12-02

- Web admin scanner reads tiny codes and every ZXing format (vendored zxing-wasm 3.1.8, Web Worker, BarcodeDetector first, jsQR last).
- Web admin no longer lags: WASM served with `immutable` caching, ETag/304 and 16 KB chunks; the scan loop pauses when hidden.
- USB HID **auto-type** of TOTP/HOTP codes from the display, web admin and touch sensor. Enter toggle saved in NVS.
- Full account names: new NVS sidecar `lbl30` (issuer 39, account 47). Fixed `totp_del` rejecting indexes above 24.
- Faster Codes page: the S3 sends account data only when the 30 s window rolls, labels change or a refresh is requested; the display builds rows once and reuses the detail overlay.
- Web admin **Rename** (`POST /api/otp/label`) and console `lbl` / `lbl set`. Label lengths are logged without secrets, and a failed `lbl30` read no longer causes empty labels to be saved.
- Names wrap up to 3 lines on the display.
- Root cause of names still cut at 15 characters: accounts added before `lbl30` existed never had full labels stored. Use Rename.

## 2026-12-01

- Camera stack (OV7670) removed; QR import is done by the browser camera or an image in web admin.
- OTP capacity raised to 30 accounts (`acc30`, migrating `acc25` and `acc2`).
- Multi-profile Wi-Fi auto-connect and BLE bond auto-reconnect. Enterprise Wi-Fi no longer freezes the UI.

## 2026-11-30

- Display became a thin LVGL UART front end with Home, Radio, DSP, Codes and Settings pages.
- WPA2/WPA3 enterprise station joins, BLE scan and LE Secure Connections pairing, two BLE links.
- BOOT-button factory reset with a display countdown and post-wipe confirmation.
- `pin_custom` stored in NVS so boot does not stall on PBKDF2. FIDO Approve sends the full 32-bit nonce.
- Brightness, LED and UI performance work on the display.

## 2026-11-02 to 2026-11-05 (v0.7)

- Boot-time PN532 probe and OLED removed; the TFT display is the UI. MAX17043 gauge on its own I2C bus; DS3231 RTC with SNTP.

## Baseline

`0.3.0-lab` of `itres-labs/esp32-fido2-lab`, validated upstream on an M5Stack AtomS3U: CTAP2 `clientPIN`, PIN-wrapped root, `credProtect`,
OpenSSH `up:false` preflight. The full history is in `git log`.
