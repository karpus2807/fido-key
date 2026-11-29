#!/usr/bin/env bash
# Source this file:  source scripts/env-idf.sh
IDF_PATH="${IDF_PATH:-$HOME/esp/esp-idf}"
if [[ ! -f "$IDF_PATH/export.sh" ]]; then
  echo "ESP-IDF not found at $IDF_PATH — run scripts/setup-esp-idf.sh first" >&2
  return 1 2>/dev/null || exit 1
fi
# shellcheck disable=SC1091
source "$IDF_PATH/export.sh"
echo "IDF_PATH=$IDF_PATH"
idf.py --version 2>/dev/null || true
