# S3 to display UART link

Newline-terminated text frames over UART1, **115200 8N1**, 3.3 V. Wiring is in [`HARDWARE.md`](HARDWARE.md).
Code: `firmware/main/uart_link.c`, `firmware/main/display_command.c` (S3) and
`display-firmware/src/fidokey_link.cpp`, `display-firmware/include/uart_line_reader.h` (display).

## Buffers

| Side | Buffer |
|---|---|
| S3 transmit status | up to 8192 bytes per frame (`LINK_STATUS`), in PSRAM |
| S3 receive line | 4096 bytes (`LINK_BUFFER`); longer lines are discarded |
| Display UART driver and line reader | 8192 bytes each |

A status frame with 18 accounts is about 2.5 to 3 KB, so the link has headroom for 30 accounts.
Frames the display cannot parse, or that start with an unexpected character, are discarded to the next newline.

## S3 to display

| Frame | Meaning |
|---|---|
| `{...}` status JSON | Device state, sent on change and at least every 750 ms |
| `LED r g b` | RGB LED colour for the display board LED (0 to 255) |
| `MSG text` | Short message for the display |
| `CD n` | Factory-reset countdown: 10 to 1 seconds left, 0 = release BOOT now, -1 = hide |
| `RST ...` | Display reboot request with a fixed token; sent three times after a factory reset |

### Status JSON

A light status frame (flags, battery, request, network, Wi-Fi scan list, saved Wi-Fi, BLE lists, notice) is sent whenever something
changes or every 750 ms. The `accounts` array and the one-time codes are added only when:

- the 30-second TOTP window rolls over,
- the account set or any label changes (label revision), or
- the display asks for a refresh.

Top-level keys include `fw`, `uptime`, `usb`, `ble`, `ble_enabled`, `ble_adv`, `ble_scan`, `ble_count`, `wifi`,
`sntp`, `rtc`, `rtc_ok`, `nfc` (always false), `otp_count`, `type_enter`, `pin_set`, `pin_custom`,
`pin_retries`, `time`, `bat`, `request`, `net`, `networks`, `saved_wifi`, `ble_devices`, `ble_peers`,
`ble_bonds`, `ble_pair`, `notice`, `notice_err` and `accounts`.

Each account:

```json
{"idx":3,"iss":"Issuer","acc":"account@example.com","kind":"totp","dig":6,"per":30,"alg":"SHA1","otp":"<6 digits>"}
```

`iss` and `acc` carry the full labels from `lbl30`. Only when both are empty (a legacy account) does the S3 send `name`
with the short 15-character fallback instead. `otp` is `null` when the time is not set.

`request` holds `pending`, `op`, `nonce` and `age` for a FIDO approval in progress.

## Display to S3

Compact JSON lines with a `cmd` field, parsed by `display_command_parse`:

| `cmd` | Fields |
|---|---|
| `approve`, `reject` | `nonce` (full 32-bit; the S3 ignores stale nonces) |
| `ready`, `refresh` | |
| `wifi`, `ble` | `enable` (S3 SoftAP and BLE) |
| `wifi_scan`, `wifi_disconnect` | |
| `wifi_connect` | `ssid`, `password`, `identity`, `username`, `anonymous`, `auth`, `eap`, `phase2`, `hidden`, `enterprise`, `validate` |
| `wifi_forget` | `ssid` |
| `totp_add` | `name`, `issuer`, `account`, `secret`, `kind`, `digits`, `period`, `counter` |
| `totp_del` | `index` (0 to 29) |
| `otp_type` | `index` (auto-type over USB) |
| `type_enter` | `enable` |
| `pin_set` | `new` (12 or more characters) |
| `pin_change` | `old`, `new` (each 12 or more characters) |
| `ap_pass` | `password` (S3 SoftAP password, 8 or more characters) |
| `ble_scan`, `ble_connect`, `ble_disconnect`, `ble_forget`, `ble_pair`, `ble_passkey` | `addr`, `enable` (accept), `passkey` |

Secrets typed on the display (Wi-Fi passwords, OTP secrets, PINs) cross this UART once and are cleared from RAM
on both sides after use. The display never stores them. Approval is bound to the request `nonce`, and the display does not send an
approve or reject without a pending request.
