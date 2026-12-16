#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_partition.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SUR-65 OTA support (web admin upload).
 * Rollback works with the current (non-rollback) bootloader: the app counts
 * its own unconfirmed boots in RTC memory and marks itself INVALID after
 * OTA_MAX_UNCONFIRMED_BOOTS, which every IDF bootloader honours (it then
 * boots the previous OTA slot or the factory app). */
#define OTA_MAX_UNCONFIRMED_BOOTS 3
#define OTA_HEALTHY_AFTER_MS      60000

/* Call first thing in app_main. Logs running slot/state; rolls back a new
 * image that keeps crashing before it was confirmed. */
void ota_update_boot_check(void);
/* Call at the end of app_main init: confirms a new image after
 * OTA_HEALTHY_AFTER_MS of uptime (esp_ota_mark_app_valid_cancel_rollback). */
void ota_update_start_health_timer(void);

/* Upload session (one at a time). */
esp_err_t ota_session_begin(size_t total_len, char *err, size_t err_len);
esp_err_t ota_session_write(const void *data, size_t len, char *err, size_t err_len);
/* esp_ota_end (image + SHA-256 check), signature hook, set boot partition. */
esp_err_t ota_session_finish(char *msg, size_t msg_len);
void ota_session_abort(void);
/* Percent of the upload written so far (0..100), for progress reporting. */
int ota_session_percent(void);
/* Restart after delay_ms (lets the HTTP response go out). */
void ota_schedule_restart(uint32_t delay_ms);
/* Short info for the web panel. */
void ota_info(char *out, size_t out_len);

/* Hook for signed-update checking. Weak default returns ESP_OK. With Secure
 * Boot v2 (step 3) esp_ota_end() itself verifies the RSA signature; this hook
 * is for any extra policy (e.g. version/anti-rollback, ATECC-held key). */
esp_err_t ota_verify_signature_hook(const esp_partition_t *part);

#ifdef __cplusplus
}
#endif

