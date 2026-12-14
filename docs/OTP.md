# TOTP / HOTP accounts

## Capacity and storage

- Up to **30 accounts** (`TOTP_MAX_ACCOUNTS`). TOTP uses 6 digits, SHA-1, 30 s by default; HOTP keeps a counter.
- Secrets up to 64 bytes live in the NVS blob `acc30` (namespace `totp`). Older stores (`acc25`, `acc2`)
  are migrated on boot.
- Each account's full labels live in the separate NVS blob **`lbl30`**: issuer (up to 39 characters),
  account (up to 47 characters), digits, algorithm and period. Secrets are never stored in `lbl30`.
- `acc30` also keeps a 15-character short `name` (`TOTP_NAME_LEN` is 16 with the terminator). It is only a fallback
  heading.
- The heading shown everywhere is `issuer · account`, else whichever exists, else the short `name`.
- If `lbl30` fails to load at boot, the firmware does not overwrite it with empty labels.
- Codes need valid time. Without it TOTP shows nothing; set time over SNTP, the DS3231, or `time set`.

## Names and Rename

Accounts added **before** `lbl30` existed were saved with only the 15-character short name
(for example an account that was `google:krajayme` is exactly 15 characters). Their full name was never stored, so
no firmware can recover it. To fix each one:

1. Open web admin, **TOTP / HOTP**, find the account.
2. Use **Rename**, enter issuer and account (for example `Google` and the full email address), save.

Rename calls `POST /api/otp/label`, changes names only, bumps a label revision so the display refreshes,
and survives reboots. At least one of issuer or account must be non-empty. The same operation exists on the
console as `lbl set`. Accounts added by QR code, `otpauth://` URI, the web Add form, the display Add form or the
console get their full names stored from the start (console adds have no issuer).

The display shows names on a full-width line that wraps to up to 3 lines; tapping an account opens a detail view
with the full name, kind, digits, period and the code (never the secret).

## Auto-type (USB HID keyboard)

The S3 is a composite USB device: one HID interface for FIDO and a second (`OTP_KBD_HID_INST`) for a keyboard.

Ways to trigger it:

- Tap an account on the display Codes page (opens the detail view and types the code).
- Tap **Type** in the display detail view, or in web admin (`POST /api/otp/type`, admin session required).
- Touch sensor in OTP mode: medium press (about 0.55 s) types the current account.

Behaviour:

- A dedicated typist task does the typing, so the web server, UART link and FIDO loop do not block.
- If the current code has less than 5 s left, it types the next code instead.
- It types the digits, then Enter if **Enter after code** is on (default on, saved in NVS key `enter`; set from the display Codes
  page or web admin).
- Requests are rate-limited to one per 2 s. The code is never logged.
- It needs the S3 USB OTG port connected to the computer, with the target field focused.
- There is no BLE HID.

## Lab console

UART0 at 115200 baud, over the COM port (`idf.py monitor`, or any terminal on `/dev/ttyACM*`). Type `help`.

| Command | Action |
|---|---|
| `help` | Show the list |
| `time` | Print Unix time, whether it is set, and whether the RTC is present |
| `time set <unix>` | Set the clock and save it to the DS3231 |
| `rtc` | Read the DS3231 and its coin-cell status |
| `totp list` | List accounts (index, kind, short name; no secrets) |
| `totp add <name> <BASE32>` | Add a TOTP account |
| `hotp add <name> <BASE32> [counter]` | Add an HOTP account |
| `hotp next <i>` | Advance an HOTP counter and print the code |
| `lbl` or `lbl dump` | Log per-account name, issuer and account **lengths** (no secrets) |
| `lbl set <i> <issuer> <account>` | Rename (the last word is the account; issuer may contain spaces) |
| `totp del <i>` | Delete one account |
| `totp clear` | Delete all accounts |
| `totp code [i]` | Print current codes (sensitive; the terminal shows live one-time codes) |

Console `totp add` and `hotp add` store the given name as the account label (up to 47 characters, no spaces) and as the short name, with no issuer. Use `lbl set` or web admin Rename to add an issuer.
