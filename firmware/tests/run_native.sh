#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
FLAGS="-std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -Imain -Itests"
cc $FLAGS tests/test_engine.c main/fido_engine.c main/cbor_min.c -o /tmp/fido-test-engine
/tmp/fido-test-engine
cc $FLAGS tests/test_ctaphid.c main/ctaphid.c -o /tmp/fido-test-hid
/tmp/fido-test-hid

cc $FLAGS tests/test_channels.c main/ctaphid.c -o /tmp/fido-test-channels
/tmp/fido-test-channels
cc $FLAGS tests/test_ssh_probe.c main/ctaphid.c main/fido_engine.c main/cbor_min.c -o /tmp/fido-test-ssh-probe
/tmp/fido-test-ssh-probe

cc $FLAGS tests/test_credprotect.c main/fido_engine.c main/cbor_min.c -o /tmp/fido-test-credprotect
/tmp/fido-test-credprotect

CJSON="${IDF_PATH:-$HOME/esp/esp-idf}/components/json/cJSON"
if [[ ! -f "$CJSON/cJSON.c" ]]; then
  echo "cJSON not found at $CJSON — source scripts/env-idf.sh or set IDF_PATH" >&2
  exit 1
fi
cc $FLAGS -I"$CJSON" tests/test_display_command.c main/display_command.c "$CJSON/cJSON.c" -o /tmp/fido-test-display-command
/tmp/fido-test-display-command


cc $FLAGS tests/test_otpauth.c main/otpauth.c -o /tmp/fido-test-otpauth
/tmp/fido-test-otpauth
