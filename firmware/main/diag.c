#include "diag.h"

#include <stdlib.h>
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "diag";

void diag_log_mem(const char *why) {
    ESP_LOGI(TAG, "[%s] internal free=%u min=%u maxblk=%u | psram free=%u min=%u",
             why ? why : "mem",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM));
#if CONFIG_FREERTOS_USE_TRACE_FACILITY
    UBaseType_t n = uxTaskGetNumberOfTasks();
    TaskStatus_t *st = heap_caps_calloc(n + 4, sizeof(TaskStatus_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!st) return;
    n = uxTaskGetSystemState(st, n + 4, NULL);
    for (UBaseType_t i = 0; i < n; i++) {
        /* On ESP-IDF the high-water mark is reported in bytes. */
        ESP_LOGI(TAG, "task %-16s prio=%2u stack_free_min=%5u B",
                 st[i].pcTaskName, (unsigned)st[i].uxCurrentPriority,
                 (unsigned)st[i].usStackHighWaterMark);
    }
    heap_caps_free(st);
#endif
}
