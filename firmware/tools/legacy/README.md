# Legacy integration scripts

Early CTAP2 bring-up scripts, kept for history and debugging. They do **not** perform the `clientPIN` exchange that a
powered-on Fidokey requires, so they cannot validate the current firmware.

For end-to-end checks use Chromium/WebAuthn (https://webauthn.io), `fido2-token`, or OpenSSH `ecdsa-sk`. For a read-only check use
`../probar_host.py`.
