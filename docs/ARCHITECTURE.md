# Architecture

## Overview

```text
                    USB OTG (composite, 2 HID interfaces)
                       |                      |
               FIDO HID (CTAPHID)      keyboard HID (OTP auto-type)
                       |                      |
   +-----------------------------+      otp_kbd (typist task)
   |  ctaphid -> fido_engine     |             ^
   |  (CTAP2) -> fido_pin        |             | otp_kbd_request(i)
   |  fido_crypto (NVS, AES-GCM) |             |
   +-----------------------------+      +--------------+       +------------+
                                        |  main loop   |<----->|  web_admin |  HTTP 80 / HTTPS 443
 touch sensor GPIO1 ------------------->| (fido_usb_   |       +------------+
 BOOT -> factory_reset                  |  main.c)     |       +------------+
                                        |              |<----->|  net_mgr   |  Wi-Fi STA/AP, SNTP, mDNS
 totp (acc30 + lbl30) <---------------->|              |       +------------+
 battery, ds3231, led_ctrl              |              |       +------------+
                                        |              |<----->|  ble_ctrl  |  NimBLE (off by default)
                                        +------+-------+       +------------+
                                               | uart_link (UART1, JSON lines)
                                               v
                                   CYD ESP32-3248S035R display (LVGL UI)
```

## S3 firmware (`firmware/main/`)

| Module | Role |
|---|---|
| `fido_usb_main.c` | `app_main`, TinyUSB setup, main loop, touch gestures, display status builder |
| `ctaphid.c`, `cbor_min.c`, `fido_engine.c` | CTAPHID framing and channels, minimal CBOR, CTAP2 commands |
| `fido_crypto.c`, `fido_pin.c` | Root secret, credential derivation, ES256, `clientPIN` protocol 1, PIN retries |
| `totp.c`, `otpauth.c` | OTP store (`acc30`, `lbl30`), TOTP/HOTP maths, `otpauth://` parser |
| `otp_kbd.c` | USB HID keyboard auto-type from its own task |
| `web_admin.c`, `web_admin.html`, `admin_store.c` | Web admin server, page, admin password and sessions |
| `net_mgr.c` | Wi-Fi STA and SoftAP, enterprise EAP, saved networks, SNTP, mDNS |
| `ble_ctrl.c` | NimBLE control, scan, LE Secure Connections pairing, bonds |
| `uart_link.c`, `display_command.c` | Display link and command parsing |
| `battery.c`, `ds3231.c`, `led_ctrl.c` | Fuel gauge and charger, RTC, LED events |
| `factory_reset.c` | BOOT-hold wipe and post-wipe confirmation |
| `lab_console.c` | UART0 console |
| `pn532_*.c` | NFC drivers kept for a future genuine PN532; not started |

The main loop polls the touch sensor, USB queue, UART link and radios every 10 ms. Anything slow (Wi-Fi scan, PBKDF2
probe, USB typing) runs on its own task so the FIDO path never blocks.

## Display firmware (`display-firmware/`)

A thin LVGL front end. It holds no secrets. State is parsed from the status frames into a `FidokeyState`
snapshot guarded by a mutex; a status revision counter lets the UI re-render only when something changed. The Codes page builds
its rows once and updates labels in place; the detail overlay is created once and reused. See
[`DISPLAY_LINK.md`](DISPLAY_LINK.md) and [`display-firmware/README.md`](../display-firmware/README.md).

## FIDO2 design

The CTAP2 core comes from `itres-labs/esp32-fido2-lab` v0.3.0-lab (MIT), extended for this hardware.

- Transport: USB HID, 64-byte reports, bounded CTAPHID channel table. CTAP2 only; no CTAP1/U2F.
- Commands: `getInfo`, `makeCredential`, `getAssertion`, `clientPIN` (protocol 1: `getRetries`, `getKeyAgreement`, `setPIN`,
  `changePIN`, `getPinToken`).
- Algorithm: ES256. Credentials are **non-resident** (`rk` false); the 33-byte credential ID carries the data and the P-256 key is derived from the root
  secret, RP ID and credential ID.
- `credProtect` policies 1, 2 and 3 are authenticated inside version-2 credential IDs. Policy 3 needs a valid per-request PIN/UV authorization.
- OpenSSH preflight `getAssertion(up:false)` returns a genuine UP=0 assertion and does not increment the counter.
- User presence: the touch sensor, or Approve on the display, which is bound to the pending request's 32-bit nonce.
- A fresh setup creates a random 32-byte root, wrapped as `root_enc_v1` with AES-256-GCM. The key comes from PBKDF2-HMAC-SHA256
  (40,000 iterations) of the 16-byte PIN hash and a random salt. The root lives in RAM only after a successful PIN check.
- The PIN is 12 to 63 bytes. Eight retries are persisted; after a boot-time block the device must be power-cycled.

## NVS records

| Namespace | Keys | Content |
|---|---|---|
| `fido_lab` | `root_enc_v1`, `counter`, `pin_retries`, `pin_custom` | Encrypted root, signature counter, retries, whether the PIN was changed from the lab default |
| `totp` | `acc30`, `lbl30` (and legacy `acc25`, `acc2` read for migration) | Secrets and short names; issuer, account, digits, period |
| `otp_kbd` | `enter` | Press Enter after the typed code |
| `admin` | `phash` | Admin password hash |
| `netcfg` | SSIDs, auth and EAP settings, SoftAP name, password and enable flag | Wi-Fi configuration |
| `blecfg` | BLE settings | Plus NimBLE bonds stored by the stack |

The firmware refuses to continue when it finds the historical plaintext key `root_v1`; migrating needs an explicit
destructive erase.

## Omitted by design

Resident credentials, CTAP1/U2F, attestation, authenticatorReset, encrypted NVS, Secure Boot, flash encryption, eFuse-backed secrets,
a secure element, FIDO over BLE or NFC.
