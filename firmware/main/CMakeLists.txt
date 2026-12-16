idf_component_register(SRCS "fido_usb_main.c" "ctaphid.c" "ctapble.c" "ble_hid.c" "diag.c" "cbor_min.c" "fido_engine.c" "fido_crypto.c" "fido_pin.c"
                              "totp.c"
                              "pn532_i2c.c" "pn532_hsu.c" "pn532_spi.c"
                              "admin_store.c" "net_mgr.c" "ble_ctrl.c" "uart_link.c" "led_ctrl.c" "factory_reset.c" "display_command.c" "web_admin.c" "battery.c" "otpauth.c" "otp_kbd.c" "ds3231.c" "i2c_bus.c" "atecc.c" "ota_update.c" "nvs_stagea.c" "fk_secure.c" "fk_provision.c"
                       INCLUDE_DIRS "."
                       EMBED_FILES "web_admin.html.gz" "jsQR.min.js.gz" "zxing-reader.js.gz" "zxing_reader.wasm.gz" "fk_defaults.bin"
                       EMBED_TXTFILES "certs/servercert.pem"
                       REQUIRES esp_tinyusb esp_driver_gpio esp_driver_i2c esp_driver_uart esp_driver_spi
                                bootloader_support esp_hw_support esp_timer nvs_flash mbedtls
                                esp_wifi wpa_supplicant esp_netif esp_event esp_http_server esp_https_server lwip bt
                                esp_adc mdns json esp-cryptoauthlib app_update esp_app_format
                                nvs_sec_provider efuse esp_partition)

# Keyboard result toast detail (USB/BLE state in the on-screen notice). The "kbdtrace"
# log lines are separate: menuconfig FIDOKEY_KBD_TRACE_LOG (default off, SUR-65).
target_compile_definitions(${COMPONENT_LIB} PRIVATE FK_KBD_TRACE=1)

# SUR-57: the defaults blob is produced by tools/fk_defaults_tool.py (needs the offline web
# secret on hp-PC). The TLS private key is no longer embedded in plain text.
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fk_defaults.bin")
    message(FATAL_ERROR "main/fk_defaults.bin missing: run tools/fk_defaults_tool.py build")
endif()
