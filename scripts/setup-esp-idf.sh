#!/usr/bin/env bash
# Install ESP-IDF v5.5.1 (matches itres-labs era) for esp32s3 only.
set -euo pipefail

IDF_VER="${IDF_VER:-v5.5.1}"
IDF_PATH="${IDF_PATH:-$HOME/esp/esp-idf}"
IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$HOME/.espressif}"

mkdir -p "$(dirname "$IDF_PATH")" "$IDF_TOOLS_PATH"

if [[ ! -d "$IDF_PATH/.git" ]]; then
  echo "Cloning ESP-IDF $IDF_VER -> $IDF_PATH"
  git clone --branch "$IDF_VER" --depth 1 --recursive \
    https://github.com/espressif/esp-idf.git "$IDF_PATH"
else
  echo "ESP-IDF already present at $IDF_PATH"
fi

cd "$IDF_PATH"
./install.sh esp32s3
echo
echo "Done. Activate with:"
echo "  source $IDF_PATH/export.sh"
echo "or:"
echo "  source /home/hp/home/projects/fidokey/scripts/env-idf.sh"
