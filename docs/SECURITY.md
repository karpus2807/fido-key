# Security

## Status

Experimental research software. It is **not** FIDO-certified and has had no independent audit. Do not use it as the only
authenticator for valuable accounts or production systems.

## What it tries to protect

- The 32-byte FIDO root is never stored in plaintext. It is wrapped with AES-256-GCM under a key derived from the CTAP2
  PIN hash (PBKDF2-HMAC-SHA256, 40,000 iterations) and decrypted into RAM only after a correct PIN.
- Credential policy `credProtect=3` is enforced per request, even while the root is unlocked.
- Web admin needs a login. Sessions expire after 30 minutes and live in RAM. Auto-type and Rename need an admin session.
- Secrets typed on the display cross the UART once and are cleared afterwards; the display stores nothing.
- Secrets, PINs and one-time codes are not written to logs. The `lbl` console command logs lengths only.

## What it does not protect against

- Offline guessing of the PIN against a copied flash or NVS image. PBKDF2 at 40,000 iterations does not make a weak PIN safe.
- Firmware replacement or malicious reflashing (no Secure Boot, no flash encryption).
- NVS rollback to an older state.
- Invasive hardware attacks, fault injection and RAM extraction.
- A compromised host while the key is unlocked.
- OTP secrets: they are stored in the `totp` NVS blob **unencrypted**, so anyone with a flash dump has them.
- Eavesdropping on HTTP (port 80). Use HTTPS, whose certificate is self-signed and whose private key is embedded in the firmware image.
- Denial of service by exhausting PIN retries.
- Anyone with physical access to the BOOT button during the 5 second window after power-up: a 10 second hold wipes NVS.

## Defaults to change

The source ships lab defaults for the admin password, the SoftAP password and the FIDO PIN
(`admin_store.h`, `net_mgr.c`, `fido_usb_main.c`). Change all three before real use. Do not copy them into documents or chat.

## Sensitive material

Never publish or commit:

- flash dumps or NVS dumps (they hold `root_enc_v1`, OTP secrets and Wi-Fi passwords),
- the PIN, admin password, SoftAP password, Wi-Fi credentials or OTP secrets,
- `firmware/main/certs/prvtkey.pem` (it is ignored by git; keep it that way),
- `sdkconfig` files from a device build,
- backups of the display firmware that embed a TLS private key (`backup/display-before-lvgl-source.tgz` is ignored for that reason).

Credential IDs and public keys are public protocol values, but review test artefacts before sharing.

## Reporting

For a public deployment, report problems privately to the maintainers first. Until a disclosure address exists, use GitHub
private vulnerability reporting if it is enabled.
