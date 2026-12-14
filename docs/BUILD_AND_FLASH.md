# Build, flash and test

## Rules before flashing

- Check the port first: `ls /dev/ttyACM* /dev/ttyUSB*`. Do not flash while the port is ambiguous.
- **Use `app-flash` for the S3.** It writes only the application and keeps NVS (FIDO PIN,
  credentials, OTP accounts, labels, Wi-Fi profiles).
- **Never run `idf.py erase-flash`** on a device you use. It deletes the FIDO root key, PIN and
  every OTP secret, and none of it can be recovered.
- Flashing the display does not touch the S3 and the reverse.

## S3 firmware (ESP-IDF)

Requirements: ESP-IDF 5.5.x with ESP32-S3 support, Python for that IDF, internet on first
build so the component manager can fetch `espressif/esp_tinyusb==2.3.0` and
`espressif/mdns` (`firmware/main/idf_component.yml`).

```bash
bash scripts/setup-esp-idf.sh        # one time: installs ESP-IDF v5.5.1 into ~/esp/esp-idf
source scripts/env-idf.sh            # every shell
cd firmware
idf.py set-target esp32s3            # first time only
idf.py build
idf.py -p /dev/ttyACM0 app-flash     # app only, keeps NVS
idf.py -p /dev/ttyACM0 monitor       # Ctrl+] to exit
```

Target settings come from `firmware/sdkconfig.defaults` (16 MB QIO flash, octal PSRAM at 80 MHz,
2 TinyUSB HID interfaces, NimBLE, 16 KB main task stack). The partition table is
`firmware/partitions.csv`: `nvs` (24 KB), `phy_init`, and a 2 MB `factory` app. There is no
OTA slot. Generated files (`build/`, `sdkconfig`, `managed_components/`, `dependencies.lock`)
are not tracked.

### TLS certificate

HTTPS needs `firmware/main/certs/servercert.pem` and `prvtkey.pem`. They are embedded into the
firmware at build time and are ignored by git, because the private key ends up inside every flash
image. To create a new self-signed pair:

```bash
cd firmware/main/certs
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=fidokey" \
  -keyout prvtkey.pem -out servercert.pem
```

### Web assets

`web_admin.html.gz`, `jsQR.min.js.gz`, `zxing-reader.js.gz` and `zxing_reader.wasm.gz` are the
embedded, gzipped web assets. After editing `web_admin.html`, regenerate its gzip before
building: `gzip -9 -k -f firmware/main/web_admin.html   # writes web_admin.html.gz`. See [`WEB_ADMIN.md`](WEB_ADMIN.md).

## Display firmware (PlatformIO)

```bash
cd display-firmware
pio run                                              # build
pio device list                                      # confirm the port
pio run -t upload --upload-port /dev/ttyUSB0         # flash the display only
pio device monitor -b 115200                         # serial log
```

The environment is `esp32dev` (`platformio.ini`): Arduino core on `espressif32@3.5.0`,
LVGL 8.3.3, TFT_eSPI 2.4.61, ArduinoJson 7. If the board refuses to enter the bootloader, hold
`BOOT`, tap `RESET`, release `BOOT`. Unplug the S3 from the same USB hub if the port is
ambiguous.

## Tests

```bash
# S3 protocol, CBOR, CTAPHID, credProtect, display commands, otpauth parser
source scripts/env-idf.sh            # tests/test_display_command.c needs IDF's cJSON
bash firmware/tests/run_native.sh    # host build with -Wall -Wextra -Werror, ASan and UBSan

# display UART line reader
g++ -std=c++17 -Idisplay-firmware/include display-firmware/tests/test_uart_line_reader.cpp -o /tmp/ulr && /tmp/ulr
```

The native tests use mocked crypto and storage. They do not exercise mbedTLS, NVS, USB,
Wi-Fi or the display.

## Host-side FIDO checks

```bash
fido2-token -L                         # list devices
fido2-token -I /dev/hidrawX            # getInfo
python3 firmware/tools/probar_host.py  # read-only getInfo via python-fido2
```

Real registration and sign-in on https://webauthn.io and an OpenSSH `ecdsa-sk` key are the only
meaningful end-to-end checks. `firmware/tools/legacy/` holds old bring-up scripts that do
not perform `clientPIN`; do not use them as validation.

## Recovery

- If the app fails to boot, `app-flash` again over the COM port. Hold BOOT and tap RESET if
  the port does not connect.
- At boot the firmware erases NVS only when the NVS driver itself reports "no free pages" or
  "new version". If the FIDO store (`fc_init`) fails to load, it **aborts** rather than erase
  secrets. Recovery from that state needs a deliberate NVS erase by the owner.
- A wrong or lost FIDO PIN cannot be reset without wiping NVS (factory reset by BOOT
  hold, see [`HARDWARE.md`](HARDWARE.md)).
