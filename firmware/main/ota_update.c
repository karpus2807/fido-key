#include "ota_update.h"

#include <stdio.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "ota";

#define OTA_RTC_MAGIC 0xF1D0CA65u
RTC_NOINIT_ATTR static uint32_t s_rtc_magic;
RTC_NOINIT_ATTR static uint32_t s_rtc_part_addr;
RTC_NOINIT_ATTR static uint32_t s_rtc_tries;

static const char *state_name(esp_ota_img_states_t st) {
    switch (st) {
    case ESP_OTA_IMG_NEW: return "new";
    case ESP_OTA_IMG_PENDING_VERIFY: return "pending_verify";
    case ESP_OTA_IMG_VALID: return "valid";
    case ESP_OTA_IMG_INVALID: return "invalid";
    case ESP_OTA_IMG_ABORTED: return "aborted";
    case ESP_OTA_IMG_UNDEFINED: return "undefined";
    default: return "?";
    }
}

static bool running_unconfirmed(const esp_partition_t *run, esp_ota_img_states_t *out) {
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (!run || run->subtype == ESP_PARTITION_SUBTYPE_APP_FACTORY) return false;
    if (esp_ota_get_state_partition(run, &st) != ESP_OK) return false;
    if (out) *out = st;
    return st == ESP_OTA_IMG_NEW || st == ESP_OTA_IMG_PENDING_VERIFY;
}

void ota_update_boot_check(void) {
    const esp_partition_t *run = esp_ota_get_running_partition();
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (run && run->subtype != ESP_PARTITION_SUBTYPE_APP_FACTORY)
        (void)esp_ota_get_state_partition(run, &st);
    const esp_app_desc_t *d = esp_app_get_description();
    ESP_LOGI(TAG, "running %s @0x%lx state=%s boot=%s app=%s idf=%s reset=%d",
             run ? run->label : "?", run ? (unsigned long)run->address : 0UL, state_name(st),
             boot ? boot->label : "?", d->version, d->idf_ver, (int)esp_reset_reason());
    if (!running_unconfirmed(run, &st)) {
        s_rtc_magic = 0;
        return;
    }
    if (s_rtc_magic != OTA_RTC_MAGIC || s_rtc_part_addr != run->address) {
        s_rtc_magic = OTA_RTC_MAGIC;
        s_rtc_part_addr = run->address;
        s_rtc_tries = 0;
    }
    s_rtc_tries++;
    ESP_LOGW(TAG, "unconfirmed image, boot attempt %lu/%d", (unsigned long)s_rtc_tries,
             OTA_MAX_UNCONFIRMED_BOOTS);
    if (s_rtc_tries > OTA_MAX_UNCONFIRMED_BOOTS) {
        s_rtc_magic = 0;
        ESP_LOGE(TAG, "new image did not reach healthy state, rolling back");
        esp_err_t e = esp_ota_mark_app_invalid_rollback_and_reboot();
        ESP_LOGE(TAG, "rollback failed (%s), keep running", esp_err_to_name(e));
    }
}

static void health_task(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(OTA_HEALTHY_AFTER_MS));
    const esp_partition_t *run = esp_ota_get_running_partition();
    if (running_unconfirmed(run, NULL)) {
        esp_err_t e = esp_ota_mark_app_valid_cancel_rollback();
        ESP_LOGW(TAG, "image confirmed healthy after %d s: %s", OTA_HEALTHY_AFTER_MS / 1000,
                 esp_err_to_name(e));
    }
    s_rtc_magic = 0;
    vTaskDelete(NULL);
}

void ota_update_start_health_timer(void) {
    if (xTaskCreate(health_task, "ota_health", 3072, NULL, 2, NULL) != pdPASS)
        ESP_LOGW(TAG, "health task create failed");
}

__attribute__((weak)) esp_err_t ota_verify_signature_hook(const esp_partition_t *part) {
    (void)part;
    return ESP_OK;
}

/* ---- upload session ---- */
static esp_ota_handle_t s_h;
static const esp_partition_t *s_part;
static size_t s_total, s_written;
static bool s_active;
static uint8_t s_head[sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) + sizeof(esp_app_desc_t)];
static size_t s_head_len;

#define SETERR(...) do { if (err && err_len) snprintf(err, err_len, __VA_ARGS__); } while (0)

esp_err_t ota_session_begin(size_t total_len, char *err, size_t err_len) {
    if (s_active) { SETERR("busy"); return ESP_ERR_INVALID_STATE; }
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (running_unconfirmed(run, &st)) {
        SETERR("running image not confirmed yet, wait %d s after boot", OTA_HEALTHY_AFTER_MS / 1000);
        return ESP_ERR_INVALID_STATE;
    }
    s_part = esp_ota_get_next_update_partition(NULL);
    if (!s_part) { SETERR("no OTA slot"); return ESP_ERR_NOT_FOUND; }
    if (total_len < 64 * 1024 || total_len > s_part->size) {
        SETERR("bad size %u (slot %u)", (unsigned)total_len, (unsigned)s_part->size);
        return ESP_ERR_INVALID_SIZE;
    }
    esp_err_t e = esp_ota_begin(s_part, OTA_WITH_SEQUENTIAL_WRITES, &s_h);
    if (e != ESP_OK) { SETERR("ota_begin %s", esp_err_to_name(e)); return e; }
    s_total = total_len;
    s_written = 0;
    s_head_len = 0;
    s_active = true;
    ESP_LOGW(TAG, "upload start: %u B -> %s @0x%lx", (unsigned)total_len, s_part->label,
             (unsigned long)s_part->address);
    return ESP_OK;
}

static esp_err_t check_head(char *err, size_t err_len) {
    const esp_image_header_t *ih = (const esp_image_header_t *)s_head;
    if (ih->magic != ESP_IMAGE_HEADER_MAGIC) { SETERR("not an ESP app image"); return ESP_ERR_INVALID_ARG; }
    if (ih->chip_id != ESP_CHIP_ID_ESP32S3) { SETERR("image is not for ESP32-S3"); return ESP_ERR_INVALID_ARG; }
    const esp_app_desc_t *nd = (const esp_app_desc_t *)(s_head + sizeof(esp_image_header_t) +
                                                        sizeof(esp_image_segment_header_t));
    if (nd->magic_word != ESP_APP_DESC_MAGIC_WORD) { SETERR("no app descriptor"); return ESP_ERR_INVALID_ARG; }
    const esp_app_desc_t *cur = esp_app_get_description();
    if (strncmp(nd->project_name, cur->project_name, sizeof(nd->project_name)) != 0) {
        SETERR("wrong project (not %s)", cur->project_name);
        return ESP_ERR_INVALID_ARG;
    }
    char v[33];
    memcpy(v, nd->version, 32); v[32] = 0;
    ESP_LOGW(TAG, "upload image version %s", v);
    return ESP_OK;
}

esp_err_t ota_session_write(const void *data, size_t len, char *err, size_t err_len) {
    if (!s_active) { SETERR("no session"); return ESP_ERR_INVALID_STATE; }
    if (s_written + len > s_total) { SETERR("too much data"); return ESP_ERR_INVALID_SIZE; }
    if (s_head_len < sizeof(s_head)) {
        size_t n = sizeof(s_head) - s_head_len;
        if (n > len) n = len;
        memcpy(s_head + s_head_len, data, n);
        s_head_len += n;
        if (s_head_len == sizeof(s_head)) {
            esp_err_t c = check_head(err, err_len);
            if (c != ESP_OK) return c;
        }
    }
    esp_err_t e = esp_ota_write(s_h, data, len);
    if (e != ESP_OK) { SETERR("ota_write %s", esp_err_to_name(e)); return e; }
    s_written += len;
    return ESP_OK;
}

int ota_session_percent(void) {
    if (!s_total) return 0;
    size_t p = s_written * 100u / s_total;
    return p > 100 ? 100 : (int)p;
}

void ota_session_abort(void) {
    if (s_active) {
        esp_ota_abort(s_h);
        ESP_LOGW(TAG, "upload aborted after %u B", (unsigned)s_written);
    }
    s_active = false;
}

esp_err_t ota_session_finish(char *msg, size_t msg_len) {
    char *err = msg; size_t err_len = msg_len;
    if (!s_active) { SETERR("no session"); return ESP_ERR_INVALID_STATE; }
    if (s_written != s_total) { ota_session_abort(); SETERR("short upload"); return ESP_ERR_INVALID_SIZE; }
    s_active = false;
    esp_err_t e = esp_ota_end(s_h);   /* verifies segments + appended SHA-256 */
    if (e != ESP_OK) { SETERR("image check failed: %s", esp_err_to_name(e)); return e; }
    e = ota_verify_signature_hook(s_part);
    if (e != ESP_OK) { SETERR("signature check failed"); return e; }
    e = esp_ota_set_boot_partition(s_part);
    if (e != ESP_OK) { SETERR("set boot %s", esp_err_to_name(e)); return e; }
    /* New image starts with a fresh unconfirmed-boot counter. */
    s_rtc_magic = 0;
    ESP_LOGW(TAG, "upload ok: %u B in %s, rebooting into it", (unsigned)s_total, s_part->label);
    if (msg && msg_len) snprintf(msg, msg_len, "%s", s_part->label);
    return ESP_OK;
}

static void restart_cb(void *arg) { (void)arg; esp_restart(); }

void ota_schedule_restart(uint32_t delay_ms) {
    static esp_timer_handle_t t;
    if (!t) {
        const esp_timer_create_args_t a = {.callback = restart_cb, .name = "ota_rst"};
        if (esp_timer_create(&a, &t) != ESP_OK) { esp_restart(); return; }
    }
    esp_timer_start_once(t, (uint64_t)delay_ms * 1000ULL);
}

void ota_info(char *out, size_t out_len) {
    const esp_partition_t *run = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (run && run->subtype != ESP_PARTITION_SUBTYPE_APP_FACTORY)
        (void)esp_ota_get_state_partition(run, &st);
    const esp_app_desc_t *d = esp_app_get_description();
    snprintf(out, out_len,
             "{\"ok\":true,\"version\":\"%.32s\",\"running\":\"%s\",\"state\":\"%s\",\"next\":\"%s\",\"next_size\":%lu}",
             d->version, run ? run->label : "?", state_name(st), next ? next->label : "none",
             next ? (unsigned long)next->size : 0UL);
}

