#pragma once
#include "esp_err.h"

/* Stage A: bring up the encrypted NVS partitions ("nvs", "otpstore") and run the
 * one-time, verified copy from the plaintext "nvs_old"/"otp_old" partitions.
 * Must run before anything else touches NVS. Returns ESP_OK when the encrypted
 * partitions are ready and hold the migrated data. */
esp_err_t nvs_stagea_init(void);
