# Fidokey

A DIY security key for personal and educational use. An **ESP32-S3** is the
authenticator and a **CYD ESP32-3248S035R** touch display is its UI. The two
boards talk over a 3.3 V UART link.

> Research firmware. Not FIDO-certified, not audited, no secure element, no
> Secure Boot, no flash encryption. Do not use it as the only factor for
> valuable accounts. See [`docs/SECURITY.md`](docs/SECURITY.md).

## What it does

| Feature | Summary |
|---|---|
| **FIDO2 / WebAuthn** | USB HID, CTAP2 only (no U2F). ES256, non-resident credentials, `clientPIN` protocol 1, `credProtect` 1/2/3. User presence from a touch sensor (GPIO1) or Approve/Reject on the display. |
| **TOTP / HOTP** | Up to **30 accounts**. Secrets live in NVS key `acc30`; full issuer and account names live in the separate NVS key `lbl30`. Codes are shown on the display and in web admin. |
| **USB HID auto-type** | Tap an account on the display or in web admin, or medium-press the touch sensor in OTP mode, and the device types the current code over a USB keyboard interface. Optional Enter, on by default. |
| **Web admin** | HTTP on port 80 and HTTPS on port 443 (self-signed). Wi-Fi, SoftAP, BLE, time, FIDO PIN, OTP accounts, rename, admin password. QR scanner built on vendored **zxing-wasm**, served from the device with no CDN. |
| **Wi-Fi** | SoftAP (**off by default**; the setting is saved in NVS and toggled from the display Radio tab or web admin) plus station mode with up to 5 saved networks. Personal (WPA2/WPA3) and **enterprise** (PEAP or TTLS, optional CA check). SNTP time, mDNS name `fidokey.local`. |
| **Bluetooth LE** | NimBLE, off by default. Used for pairing, bonds and control only. FIDO is not carried over BLE. |
| **Time** | DS3231 RTC keeps time across power loss. SNTP or the console `time set` command sets it. |
| **Battery** | MAX17043/44 gauge with an ADC fallback, charge status from a TP4056. |
| **Lab console** | UART0 command line for time, OTP accounts and labels. See [`docs/OTP.md`](docs/OTP.md). |

Not implemented: NFC (PN532 drivers are in the tree but never started), resident
credentials, CTAP1/U2F, attestation, a camera.

## Repository layout

```text
firmware/            ESP-IDF app for the ESP32-S3 (main/, tests/, tools/)
display-firmware/    PlatformIO/Arduino + LVGL app for the CYD display
docs/                current documentation (see below)
progress/            dated work log; archive/ holds the original brief and early evaluations
scripts/             ESP-IDF install and environment helpers
vendor/              upstream reference clones (git submodules); not part of the build
```

## Documentation

| Doc | Contents |
|---|---|
| [`docs/HARDWARE.md`](docs/HARDWARE.md) | Boards, GPIO map, wiring, power, USB ports |
| [`docs/BUILD_AND_FLASH.md`](docs/BUILD_AND_FLASH.md) | Toolchains, build, flash, tests, factory reset, recovery |
| [`docs/WEB_ADMIN.md`](docs/WEB_ADMIN.md) | Web admin, HTTP API, QR scanner, Wi-Fi |
| [`docs/OTP.md`](docs/OTP.md) | TOTP/HOTP storage, names, Rename, auto-type, lab console |
| [`docs/DISPLAY_LINK.md`](docs/DISPLAY_LINK.md) | UART JSON protocol between the S3 and the display |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Firmware structure, FIDO design, NVS records |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model and handling of sensitive material |
| [`display-firmware/README.md`](display-firmware/README.md) | Display firmware: UI pages, build, flash |
| [`firmware/CHANGELOG.md`](firmware/CHANGELOG.md) | What changed, by date |

## Quick start

```bash
# S3 firmware (ESP-IDF 5.5.x, target esp32s3)
source scripts/env-idf.sh
cd firmware
idf.py build
idf.py -p /dev/ttyACM0 app-flash      # app only; keeps NVS (FIDO PIN, OTP accounts)

# Display firmware (PlatformIO)
cd display-firmware
pio run -t upload --upload-port /dev/ttyUSB0
```

Check the port with `ls /dev/ttyACM* /dev/ttyUSB*` before flashing. Never use
`erase-flash`: it deletes the FIDO root key, the PIN and every OTP secret.

## First connection

1. Turn on the S3 SoftAP from the display (Radio tab), or join a saved Wi-Fi network.
   The SoftAP name is `Fidokey-XXXX` (last two bytes of the MAC) unless it was renamed.
2. Open `http://192.168.4.1` over the SoftAP, or `http(s)://<station IP>` over your
   network (the IP is under "S3 network details" on the display Radio tab; `fidokey.local` also resolves by mDNS).
   Use `https://` for the browser camera and accept the self-signed certificate.
3. Log in as `admin`. The default admin password, the default SoftAP password and
   the default FIDO PIN are set in the source (`firmware/main/admin_store.h`,
   `firmware/main/net_mgr.c`, `firmware/main/fido_usb_main.c`). Change all three
   before real use: admin password in web admin, SoftAP password from the display or
   web admin, FIDO PIN from web admin.

## Known limits

- **Legacy OTP accounts are cut at 15 characters.** Accounts added before the `lbl30`
  store existed only kept a 15-character short name. The full name cannot be recovered.
  Use **Rename** (web admin, Codes page) to enter issuer and account. The secret is untouched.
  Accounts added by QR, `otpauth://` URI or the Add form store the full name automatically.
- Names are limited to 39 characters (issuer) and 47 characters (account).
- The camera has been removed from the hardware and firmware. QR scanning uses the
  *browser's* camera in web admin, or an image upload.
- Display Wi-Fi and BLE (B1) and S3 Wi-Fi and BLE (B2) are separate radios.
- HTTP is not encrypted; use HTTPS (self-signed) when typing secrets over Wi-Fi.
- BLE HID auto-type is not implemented; auto-type is USB only.
- TOTP needs valid time. Without a DS3231 coin cell, set the time by Wi-Fi/SNTP or the console `time set` command after each power cycle.
- The SoftAP password must be at least 8 characters; a shorter one makes the AP open.

## Licence

Application code follows the upstream MIT licence (`firmware/LICENSE`).
`vendor/itres-labs-esp32-fido2-lab` (MIT) is the origin of the CTAP2 core.
`vendor/FromRiga82-esp32c3` is AGPL-3.0 and is reference only. zxing-wasm and jsQR
keep their own licences (`firmware/main/zxing-wasm-LICENSE.txt`).
