#!/bin/bash
# SUR-65: USB app update that respects "whichever slot is active".
# Reads otadata (read-only), finds the active OTA slot, writes build/fidokey.bin into the
# INACTIVE OTA slot and points otadata at it.
# Since 23:29 IST the S3 boots from ota_1, so a plain write to 0x240000 would not boot.
# Never writes the bootloader, the partition table, NVS, otpstore or the running slot; never erases.
# Usage: tools/flash_app_ota0.sh          dry run: shows the active and target slot
#        tools/flash_app_ota0.sh --write  actually flashes
# Opening the port resets the S3; afterwards it asks for the PIN.
# Stage A (2026-12-16): only flash builds that contain nvs_stagea.c (encrypted NVS layout).
# The partition table is never written here; it is already the Stage A table.
set -e
echo "STAGE B ACTIVE (2026-12-16): Secure Boot + Flash Encryption are on. This plaintext script would break the board."
echo "Use web OTA with a signed image, or /home/hp/home/logs/fidokey-stageB/RESCUE.md."
exit 1
MODE=dry
[ "$1" = "--write" ] && MODE=write
P=/dev/serial/by-id/usb-1a86_USB_Single_Serial_5D2F011836-if00
V=$(udevadm info -q property -n "$P" | grep -E "ID_VENDOR_ID|ID_MODEL_ID|ID_SERIAL_SHORT" | sort | tr '\n' ' ')
case "$V" in *"ID_MODEL_ID=55d3"*"ID_SERIAL_SHORT=5D2F011836"*"ID_VENDOR_ID=1a86"*) ;; *) echo "wrong port: $V"; exit 1;; esac
cd "$(dirname "$0")/.."
. /home/hp/esp/esp-idf/export.sh >/dev/null 2>&1 || true
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
python -m esptool --chip esp32s3 -p "$P" -b 921600 read_flash 0x230000 0x2000 "$TMP/otadata.bin" >/dev/null 2>&1
PLAN=$(python3 - "$TMP/otadata.bin" "$TMP/otadata-new.bin" <<'PY'
import struct, binascii, sys
d = open(sys.argv[1], 'rb').read()
def crc(seq): return binascii.crc32(struct.pack('<I', seq), 0xFFFFFFFF) & 0xFFFFFFFF
def entry(sec):
    b = d[sec*0x1000:(sec+1)*0x1000]
    seq, = struct.unpack('<I', b[0:4]); state, = struct.unpack('<I', b[24:28]); c, = struct.unpack('<I', b[28:32])
    ok = seq != 0xFFFFFFFF and c == crc(seq) and state not in (3, 4)   # 3=INVALID 4=ABORTED
    return seq, ok
e = [entry(0), entry(1)]
valid = [i for i in (0, 1) if e[i][1]]
if not valid:
    active, seq, act_sec = 'factory', 0, -1
else:
    act_sec = max(valid, key=lambda i: e[i][0])
    seq = e[act_sec][0]
    active = 'ota_%d' % ((seq - 1) % 2)
target = 'ota_1' if active == 'ota_0' else 'ota_0'
tidx = 0 if target == 'ota_0' else 1
new_seq = seq + 1
while (new_seq - 1) % 2 != tidx:
    new_seq += 1
ent = struct.pack('<I', new_seq) + b'\xff'*20 + struct.pack('<I', 0xFFFFFFFF) + struct.pack('<I', crc(new_seq))
img = bytearray(d)
wsec = 1 - act_sec if act_sec >= 0 else 0
img[wsec*0x1000:(wsec+1)*0x1000] = ent + b'\xff'*(0x1000-32)
open(sys.argv[2], 'wb').write(img)
print(active, target, '0x240000' if target == 'ota_0' else '0x580000')
PY
)
set -- $PLAN
[ -n "$3" ] || { echo "could not read otadata"; exit 1; }
echo "active=$1 target=$2 offset=$3"
if [ "$MODE" != "write" ]; then echo "dry run only; pass --write to flash"; exit 0; fi
python -m esptool --chip esp32s3 -p "$P" -b 921600 --after no_reset write_flash --flash_mode keep --flash_freq keep --flash_size keep "$3" build/fidokey.bin
python -m esptool --chip esp32s3 -p "$P" -b 921600 write_flash --flash_mode keep --flash_freq keep --flash_size keep 0x230000 "$TMP/otadata-new.bin"
