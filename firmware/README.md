# Fidokey S3 firmware

ESP-IDF application for the ESP32-S3 authenticator. Project overview, hardware and the build and
flash procedure are in the top-level docs; this file only maps the folder.

```text
main/          application sources (see docs/ARCHITECTURE.md)
  certs/       TLS certificate and key for HTTPS (git-ignored, embedded at build time)
  web_admin.html, *.gz   web admin page and scanner assets embedded into the image
tests/         native host tests (bash tests/run_native.sh)
tools/         probar_host.py (read-only getInfo); legacy/ old bring-up scripts
partitions.csv nvs 24 KB, phy_init, 2 MB factory app
sdkconfig.defaults   target and feature defaults
VERSION        firmware version string
```

Quick commands (run from `firmware/` after `source ../scripts/env-idf.sh`):

```bash
idf.py build
idf.py -p /dev/ttyACM0 app-flash     # keeps NVS (PIN, credentials, OTP accounts)
idf.py -p /dev/ttyACM0 monitor
bash tests/run_native.sh
```

Never use `erase-flash` on a device in use. Full instructions: [`../docs/BUILD_AND_FLASH.md`](../docs/BUILD_AND_FLASH.md).
Licence: MIT ([`LICENSE`](LICENSE)); the CTAP2 core derives from `itres-labs/esp32-fido2-lab`.
