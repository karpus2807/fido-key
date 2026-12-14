# Web admin

A single-page admin UI served by the S3 (`firmware/main/web_admin.c`, page in `web_admin.html`).

## Access

| How | URL |
|---|---|
| SoftAP (turn it on from the display Radio tab or from web admin) | `http://192.168.4.1` or `https://192.168.4.1` |
| Station network | `http(s)://<station IP>` or `http://fidokey.local` (mDNS) |

- HTTP listens on port **80** and HTTPS on port **443**. Both serve the same routes.
- The HTTPS certificate is self-signed (see [`BUILD_AND_FLASH.md`](BUILD_AND_FLASH.md)). Browsers require HTTPS (a secure
  context) before they allow camera access, so use `https://` for live QR scanning.
- Username is always `admin`. The password is stored as a hash in NVS; the factory default is set in
  `firmware/main/admin_store.h`. The page warns while the default is still in use. Change it
  (4 to 64 characters).
- A login creates a session cookie (`sid`, HttpOnly, SameSite=Strict). Sessions live in RAM, expire after
  30 minutes without use, and are lost on reboot.
- The httpd servers keep the default 7 open sockets (raising it broke startup), with keep-alive on.

## Sections

| Section | What it does |
|---|---|
| Device status | Time, SNTP, RTC state, battery, Wi-Fi and BLE state, FIDO PIN state, OTP count |
| Wi-Fi | Scan, connect, disconnect, forget. Open, personal and **enterprise** networks. |
| SoftAP | Enable or disable, set SSID and password (8 or more characters; shorter makes the AP open) |
| Bluetooth LE | Enable, advertise, set name |
| Time / SNTP | Resync from NTP, or set the Unix time (also writes the DS3231) |
| FIDO clientPIN | Set or change the PIN |
| TOTP / HOTP | List with live codes, add, **Rename**, delete, HOTP next, type, "Enter after code" toggle, QR scanner, manual add |
| Admin password | Change the web admin password |

### Enterprise Wi-Fi

Station join accepts `identity`, `username`, `anonymous` (outer identity) and `password`,
`eap` = PEAP or TTLS, `phase2` = MSCHAPv2 or PAP, `hidden`, and an optional PEM CA certificate
(`ca`, up to 2048 bytes) with `validate`. Without a CA the server certificate is **not** validated, which is weaker
and is logged as such. Up to 5 networks are saved in NVS and the device auto-connects to them.

### QR and barcode scanner

All scanner code is served by the device, with no CDN:

- `/zxing-reader.js` and `/zxing_reader.wasm` are the vendored **zxing-wasm 3.1.8** reader.
- `/jsQR.min.js` is the last-resort fallback.
- Assets are sent gzipped (`.gz` embedded in flash), in 16 KB chunks, with `ETag` and `immutable`
  caching, so the 409 KB WASM is downloaded once per browser.

Detection order: the browser's `BarcodeDetector` first, then ZXing running in a Web Worker, then jsQR. The worker keeps the UI
thread free. The scan loop pauses when the page is hidden and stops when you leave the OTP section.

- Live camera: requests 4K, then 1080p, then whatever the camera gives; scans centre regions at 1/2, 1/3 and 1/4 of the frame.
- Photo capture and file upload: scans tiles across the whole image, which finds very small codes.
- `otpauth://` and Google Authenticator migration codes add accounts directly. Any other code type shows its
  format and decoded text with a **Copy** button, and nothing is stored.

If the page is edited, regenerate the gzip (`gzip -9 -k -f firmware/main/web_admin.html`) before building.

## HTTP API

JSON in and out. Every route except `/api/login` and `/api/logout` needs the session cookie.
Failures return `{"ok":false,"error":"..."}`.

| Method and path | Body | Purpose |
|---|---|---|
| `GET /` | | The page (gzip, no-store) |
| `GET /jsQR.min.js`, `/zxing-reader.js`, `/zxing_reader.wasm` | | Scanner assets |
| `POST /api/login` | `user`, `pass` | Start a session |
| `POST /api/logout` | | End it |
| `GET /api/status` | | Device status |
| `POST /api/admin/password` | `old`, `pass` | Change admin password |
| `GET /api/wifi/scan` | | Scan results |
| `POST /api/wifi/connect` | `ssid`, `pass`, enterprise fields above, `auth`, `ca` | Join a network |
| `POST /api/wifi/disconnect`, `/api/wifi/forget` | `ssid` for forget | |
| `POST /api/wifi/ap` | `ssid`, `pass`, `enable` | SoftAP settings |
| `POST /api/ble/enable`, `/api/ble/advertise` | `on` | BLE switches |
| `POST /api/ble/name` | `name` | BLE name |
| `POST /api/time/sync` | | Re-run SNTP |
| `POST /api/time/set` | `unix` | Set time |
| `POST /api/pin/set` | `pin` | Set FIDO PIN |
| `POST /api/pin/change` | `old`, `pin` | Change FIDO PIN |
| `GET /api/otp` | | Accounts with issuer, account, kind, digits, period, live code |
| `POST /api/otp/add` | `kind` (`totp` or `hotp`), `name`, `issuer`, `account`, `secret`, `digits`, `period`, `counter` | Add an account |
| `POST /api/otp/label` | `i`, `issuer`, `account` | **Rename**: change names only; the secret is never read or changed |
| `POST /api/otp/del` | `i` | Delete one account |
| `POST /api/otp/clear` | | Delete all accounts |
| `POST /api/otp/hotp_next` | `i` | Advance an HOTP counter |
| `POST /api/otp/type` | `i` | Auto-type the code over USB HID |
| `POST /api/otp/enter` | `on` (omit to read) | Get or set "press Enter after the code" |

`GET /api/otp` returns live one-time codes. It needs a login, but treat the connection as
sensitive and prefer HTTPS.
