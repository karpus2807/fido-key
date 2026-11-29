idf_component_register(SRCS "fido_usb_main.c" "ctaphid.c" "cbor_min.c" "fido_engine.c" "fido_crypto.c" "fido_pin.c"
                              "ssd1306.c" "ui.c" "totp.c" "lab_console.c"
                              "pn532_i2c.c" "pn532_hsu.c" "pn532_spi.c"
                              "admin_store.c" "net_mgr.c" "ble_ctrl.c" "web_admin.c" "battery.c" "otp_kbd.c" "ds3231.c"
                       INCLUDE_DIRS "."
                       EMBED_FILES "web_admin.html" "jsQR.min.js"
                       EMBED_TXTFILES "certs/servercert.pem" "certs/prvtkey.pem"
                       REQUIRES esp_tinyusb esp_driver_gpio esp_driver_i2c esp_driver_uart esp_driver_spi
                                bootloader_support esp_hw_support esp_timer nvs_flash mbedtls
                                esp_wifi esp_netif esp_event esp_http_server esp_https_server lwip bt
                                esp_adc mdns)
