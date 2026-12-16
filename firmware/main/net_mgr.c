#include "net_mgr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "battery.h"
#include "esp_eap_client.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_sntp.h"
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mdns.h"
#include "nvs.h"
#include "totp.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "fk_secure.h"
#include "mbedtls/platform_util.h"
#include "uart_link.h"

static const char *TAG = "net";
static const char *NVS_NS = "netcfg";

#define DEF_AP_SSID "Fidokey-AP"
/* SoftAP default / legacy passwords come from the encrypted defaults blob (fk_secure.h). */

#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

static EventGroupHandle_t s_wifi_eg;
static esp_netif_t *s_ap_netif;
static esp_netif_t *s_sta_netif;
static bool s_started;
static bool s_ap_enable = false;
static bool s_sta_enable = true;      /* NVS sta_en; off = no STA activity at all */
static volatile bool s_manual_hold;   /* set by forget-current; cleared by a user connect/STA enable */
static int8_t s_tx_power = 60;
static bool s_sntp_ok;
static char s_ap_ssid[NET_SSID_MAX + 1] = DEF_AP_SSID;
static char s_ap_pass[NET_PASS_MAX + 1];
static net_sta_cfg_t s_sta;
static char *s_ca;
static size_t s_ca_len;
static bool s_ent_on;
static int s_retry;
static net_scan_ap_t s_scan_cache[16];
static int s_scan_cache_count;
static net_sta_cfg_t s_saved[NET_SAVED_MAX];
static uint32_t s_saved_used[NET_SAVED_MAX];
static uint32_t s_use_seq;
static volatile bool s_need_autoconnect;
static volatile uint8_t s_failed_mask;
static TickType_t s_auto_cooldown;

typedef enum {
    NET_JOB_CONNECT = 1,
    NET_JOB_DISCONNECT,
    NET_JOB_FORGET,
    NET_JOB_SCAN,
    NET_JOB_AP_SET,
    NET_JOB_STA_SET,
} net_job_type_t;

/* Heap-owned completion record shared by the caller and the net_jobs worker.
 * Two references (caller + worker); whoever drops the last one frees it, so a
 * caller timing out can never leave the worker pointing at its stack or at a
 * deleted semaphore. */
typedef struct {
    SemaphoreHandle_t done;
    esp_err_t result;
    int refs;
} net_waiter_t;

static portMUX_TYPE s_waiter_lock = portMUX_INITIALIZER_UNLOCKED;

static void net_waiter_release(net_waiter_t *w) {
    if (!w) return;
    portENTER_CRITICAL(&s_waiter_lock);
    int left = --w->refs;
    portEXIT_CRITICAL(&s_waiter_lock);
    if (left == 0) {
        if (w->done) vSemaphoreDelete(w->done);
        free(w);
    }
}

typedef struct {
    net_job_type_t type;
    net_sta_cfg_t sta;
    char ap_ssid[NET_SSID_MAX + 1];
    char ap_pass[NET_PASS_MAX + 1];
    uint8_t ap_has_ssid;
    uint8_t ap_has_pass;
    uint8_t ap_enable;
    uint8_t sta_enable;
    net_waiter_t *waiter;
} net_job_t;

static QueueHandle_t s_job_q;
static volatile bool s_need_reconnect;
static volatile bool s_need_sntp;
static volatile bool s_need_mdns;
static volatile bool s_scan_ready;
static char s_notice[80];
static volatile uint8_t s_notice_err;
static volatile uint8_t s_notice_ready;
static portMUX_TYPE s_notice_lock = portMUX_INITIALIZER_UNLOCKED;

/* Guards s_sta, s_saved/s_saved_used, the scan cache and the CA buffers, which
 * the net worker, the Wi-Fi event task, httpd and the FIDO loop all touch.
 * Recursive, so helpers that nest are fine. Blocking Wi-Fi scans run outside it. */
static SemaphoreHandle_t s_net_mu;
static portMUX_TYPE s_net_mu_init = portMUX_INITIALIZER_UNLOCKED;
static bool net_lock_ms(uint32_t ms) {
    if (!s_net_mu) {
        SemaphoreHandle_t fresh = xSemaphoreCreateRecursiveMutex();
        portENTER_CRITICAL(&s_net_mu_init);
        if (!s_net_mu) { s_net_mu = fresh; fresh = NULL; }
        portEXIT_CRITICAL(&s_net_mu_init);
        if (fresh) vSemaphoreDelete(fresh);
    }
    if (!s_net_mu) return false;
    return xSemaphoreTakeRecursive(s_net_mu, ms == UINT32_MAX ? portMAX_DELAY : pdMS_TO_TICKS(ms)) == pdTRUE;
}
static void net_lock(void) { (void)net_lock_ms(UINT32_MAX); }
static void net_unlock(void) { if (s_net_mu) xSemaphoreGiveRecursive(s_net_mu); }
bool net_mgr_quiesce(uint32_t ms) { return net_lock_ms(ms); }

static void post_notice(const char *msg, bool err) {
    portENTER_CRITICAL(&s_notice_lock);
    strncpy(s_notice, msg ? msg : "", sizeof(s_notice) - 1);
    s_notice[sizeof(s_notice) - 1] = 0;
    s_notice_err = err ? 1 : 0;
    s_notice_ready = 1;
    portEXIT_CRITICAL(&s_notice_lock);
}

static void wipe_str(char *s, size_t n) {
    if (!s) return;
    volatile char *p = s;
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

static void wipe_cfg(net_sta_cfg_t *c) {
    if (!c) return;
    wipe_str(c->password, sizeof(c->password));
    wipe_str(c->identity, sizeof(c->identity));
    wipe_str(c->username, sizeof(c->username));
    wipe_str(c->anonymous, sizeof(c->anonymous));
    memset(c, 0, sizeof(*c));
    c->authmode = NET_AUTH_AUTO;
}

bool net_mgr_auth_is_enterprise(uint8_t authmode) {
    return authmode == WIFI_AUTH_WPA2_ENTERPRISE ||
           authmode == WIFI_AUTH_WPA3_ENTERPRISE ||
           authmode == WIFI_AUTH_WPA2_WPA3_ENTERPRISE ||
           authmode == WIFI_AUTH_WPA_ENTERPRISE ||
           authmode == WIFI_AUTH_WPA3_ENT_192;
}

static uint8_t lookup_scan_auth(const char *ssid) {
    if (!ssid || !ssid[0]) return NET_AUTH_AUTO;
    int8_t best = -127;
    uint8_t auth = NET_AUTH_AUTO;
    net_lock();
    for (int i = 0; i < s_scan_cache_count; i++) {
        if (strcmp(s_scan_cache[i].ssid, ssid) != 0) continue;
        if (auth == NET_AUTH_AUTO || s_scan_cache[i].rssi > best) {
            best = s_scan_cache[i].rssi;
            auth = s_scan_cache[i].authmode;
        }
    }
    net_unlock();
    return auth;
}

static int saved_index(const char *ssid) {
    if (!ssid || !ssid[0]) return -1;
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (strcmp(s_saved[i].ssid, ssid) == 0) return i;
    }
    return -1;
}

static void remember_profile(const net_sta_cfg_t *cfg) {
    if (!cfg || !cfg->ssid[0]) return;
    int slot = saved_index(cfg->ssid);
    if (slot < 0) {
        for (int i = 0; i < NET_SAVED_MAX; i++) {
            if (!s_saved[i].ssid[0]) { slot = i; break; }
        }
    }
    if (slot < 0) {
        /* List full: replace the least-recently-used slot that is not the
         * currently associated/working profile. */
        uint32_t oldest = 0xFFFFFFFFu;
        for (int i = 0; i < NET_SAVED_MAX; i++) {
            if (s_sta.ssid[0] && strcmp(s_saved[i].ssid, s_sta.ssid) == 0) continue;
            if (s_saved_used[i] <= oldest) {
                oldest = s_saved_used[i];
                slot = i;
            }
        }
        if (slot < 0) slot = 0;
        ESP_LOGI(TAG, "saved Wi-Fi list full, replacing least-recent profile");
    }
    wipe_cfg(&s_saved[slot]);
    s_saved[slot] = *cfg;
    s_saved[slot].ssid[NET_SSID_MAX] = 0;
    s_saved_used[slot] = ++s_use_seq;
}

static bool fill_missing_from_saved(net_sta_cfg_t *cfg) {
    if (!cfg || !cfg->ssid[0]) return false;
    int i = saved_index(cfg->ssid);
    if (i < 0) return false;
    const net_sta_cfg_t *src = &s_saved[i];
    if (!cfg->password[0] && src->password[0])
        memcpy(cfg->password, src->password, sizeof(cfg->password));
    if (!cfg->identity[0] && src->identity[0])
        memcpy(cfg->identity, src->identity, sizeof(cfg->identity));
    if (!cfg->username[0] && src->username[0])
        memcpy(cfg->username, src->username, sizeof(cfg->username));
    if (!cfg->anonymous[0] && src->anonymous[0])
        memcpy(cfg->anonymous, src->anonymous, sizeof(cfg->anonymous));
    if (cfg->authmode == NET_AUTH_AUTO) cfg->authmode = src->authmode;
    if (!cfg->enterprise && src->enterprise) cfg->enterprise = 1;
    if (!cfg->eap && src->eap) cfg->eap = src->eap;
    if (!cfg->phase2 && src->phase2) cfg->phase2 = src->phase2;
    if (!cfg->hidden && src->hidden) cfg->hidden = src->hidden;
    if (!cfg->validate_ca && src->validate_ca) cfg->validate_ca = src->validate_ca;
    return true;
}

static void mark_failed_current(void) {
    int i = saved_index(s_sta.ssid);
    if (i >= 0) s_failed_mask |= (uint8_t)(1u << i);
}

static bool has_untried_saved(void) {
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (s_saved[i].ssid[0] && (s_failed_mask & (uint8_t)(1u << i)) == 0)
            return true;
    }
    return false;
}

static int scan_rssi_of(const char *ssid) {
    if (!ssid || !ssid[0]) return -1000;
    int best = -1000;
    for (int i = 0; i < s_scan_cache_count; i++) {
        if (strcmp(s_scan_cache[i].ssid, ssid) != 0) continue;
        if (best == -1000 || s_scan_cache[i].rssi > best)
            best = s_scan_cache[i].rssi;
    }
    return best;
}

static bool pick_next_profile(net_sta_cfg_t *out) {
    if (!out) return false;
    int best = -1;
    int best_rssi = -1000;
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (!s_saved[i].ssid[0]) continue;
        if (s_failed_mask & (uint8_t)(1u << i)) continue;
        int r = scan_rssi_of(s_saved[i].ssid);
        if (r > best_rssi) {
            best_rssi = r;
            best = i;
        }
    }
    if (best >= 0 && best_rssi > -1000) {
        *out = s_saved[best];
        return true;
    }
    /* Hidden / not-in-scan saved profiles: try most recently used first. */
    int hid = -1;
    uint32_t best_used = 0;
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (!s_saved[i].ssid[0]) continue;
        if (s_failed_mask & (uint8_t)(1u << i)) continue;
        if (scan_rssi_of(s_saved[i].ssid) > -1000) continue;
        if (hid < 0 || s_saved_used[i] >= best_used) {
            best_used = s_saved_used[i];
            hid = i;
        }
    }
    if (hid < 0) return false;
    *out = s_saved[hid];
    return true;
}

/* ---- Wi-Fi secrets sealed with the chip data key (SUR-57) ----
 * One sealed record "wsec2" = AP password + STA password + saved profiles. Marker "seal":
 *   0 = plain keys only, 1 = sealed copy written and verified (plain kept),
 *   2 = sealed only (plain ap_pass / sta_pass / sta_saved erased on the boot AFTER the
 *       copy was made, i.e. after the chip-derived key proved stable across a reboot). */
typedef struct {
    char ap_pass[NET_PASS_MAX + 1];
    char sta_pass[NET_PASS_MAX + 1];
    net_sta_cfg_t saved[NET_SAVED_MAX];
} net_secrets_t;
#define WSEC_KEY "wsec2"
static uint8_t s_seal_state;
static bool s_seal_broken;   /* marker 2 but unreadable: never overwrite the sealed record */

static void secrets_fill(net_secrets_t *x) {
    memset(x, 0, sizeof(*x));
    memcpy(x->ap_pass, s_ap_pass, sizeof(x->ap_pass));
    memcpy(x->sta_pass, s_sta.password, sizeof(x->sta_pass));
    memcpy(x->saved, s_saved, sizeof(x->saved));
}

static void secrets_apply(const net_secrets_t *x) {
    memcpy(s_ap_pass, x->ap_pass, sizeof(s_ap_pass));
    s_ap_pass[sizeof(s_ap_pass) - 1] = 0;
    memcpy(s_sta.password, x->sta_pass, sizeof(s_sta.password));
    s_sta.password[sizeof(s_sta.password) - 1] = 0;
    memcpy(s_saved, x->saved, sizeof(s_saved));
}

static void net_seal_attach(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    uint8_t st = 0;
    (void)nvs_get_u8(h, "seal", &st);
    net_secrets_t *a = heap_caps_calloc(1, sizeof(*a), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    net_secrets_t *b = heap_caps_calloc(1, sizeof(*b), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!a || !b) {
        ESP_LOGE(TAG, "wifi seal: no RAM");
        if (st >= 2) s_seal_broken = true;
        goto out;
    }
    if (st >= 1) {
        size_t n = 0;
        esp_err_t e = fk_seal_read(h, WSEC_KEY, a, sizeof(*a), &n);
        if (e == ESP_OK && n == sizeof(*a)) {
            secrets_apply(a);
            s_seal_state = st;
            if (st == 1) {
                static const char *plain[] = {"ap_pass", "sta_pass", "sta_saved"};
                esp_err_t x = ESP_OK;
                for (int i = 0; i < 3 && x == ESP_OK; i++) {
                    x = nvs_erase_key(h, plain[i]);
                    if (x == ESP_ERR_NVS_NOT_FOUND) x = ESP_OK;
                }
                if (x == ESP_OK) x = nvs_set_u8(h, "seal", 2);
                if (x == ESP_OK) x = nvs_commit(h);
                if (x == ESP_OK) {
                    s_seal_state = 2;
                    ESP_LOGW(TAG, "wifi seal: sealed copy confirmed after reboot, plain copies erased");
                }
            }
        } else if (st == 1) {
            /* Sealed copy not verifiable: discard it and keep the plain values. */
            (void)nvs_erase_key(h, WSEC_KEY);
            (void)nvs_set_u8(h, "seal", 0);
            (void)nvs_commit(h);
            ESP_LOGE(TAG, "wifi seal: sealed copy unreadable (%s); plain copy kept, will retry", esp_err_to_name(e));
        } else {
            s_seal_broken = true;
            s_ap_pass[0] = 0;
            s_sta.password[0] = 0;
            memset(s_saved, 0, sizeof(s_saved));
            ESP_LOGE(TAG, "wifi seal: sealed Wi-Fi data unreadable (%s): chip problem, saved networks unavailable",
                     esp_err_to_name(e));
        }
        goto out;
    }
    if (!fk_seal_ready()) goto out;
    /* Migration 0 -> 1: write, read back, compare, then set the marker. */
    secrets_fill(a);
    size_t n = 0;
    esp_err_t e = fk_seal_write(h, WSEC_KEY, a, sizeof(*a));
    if (e == ESP_OK) e = nvs_commit(h);
    if (e == ESP_OK) e = fk_seal_read(h, WSEC_KEY, b, sizeof(*b), &n);
    if (e == ESP_OK && (n != sizeof(*a) || memcmp(a, b, sizeof(*a)) != 0)) e = ESP_ERR_INVALID_CRC;
    if (e == ESP_OK) e = nvs_set_u8(h, "seal", 1);
    if (e == ESP_OK) e = nvs_commit(h);
    if (e == ESP_OK) {
        s_seal_state = 1;
        ESP_LOGW(TAG, "wifi seal: sealed copy written and verified; plain copy kept until next boot");
    } else {
        ESP_LOGE(TAG, "wifi seal: migration failed (%s); plain storage kept", esp_err_to_name(e));
    }
out:
    if (a) { mbedtls_platform_zeroize(a, sizeof(*a)); heap_caps_free(a); }
    if (b) { mbedtls_platform_zeroize(b, sizeof(*b)); heap_caps_free(b); }
    nvs_close(h);
}

static esp_err_t save_sealed_secrets(nvs_handle_t h) {
    net_secrets_t *a = heap_caps_calloc(1, sizeof(*a), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!a) return ESP_ERR_NO_MEM;
    secrets_fill(a);
    esp_err_t e = fk_seal_write(h, WSEC_KEY, a, sizeof(*a));
    mbedtls_platform_zeroize(a, sizeof(*a));
    heap_caps_free(a);
    return e;
}

static void load_cfg(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t n = sizeof(s_ap_ssid);
    (void)nvs_get_str(h, "ap_ssid", s_ap_ssid, &n);
    n = sizeof(s_ap_pass);
    (void)nvs_get_str(h, "ap_pass", s_ap_pass, &n);
    uint8_t ap_en = 0;
    if (nvs_get_u8(h, "ap_en", &ap_en) == ESP_OK) s_ap_enable = ap_en != 0;
    uint8_t sta_en = 1;
    if (nvs_get_u8(h, "sta_en", &sta_en) == ESP_OK) s_sta_enable = sta_en != 0;

    n = sizeof(s_sta.ssid);
    (void)nvs_get_str(h, "sta_ssid", s_sta.ssid, &n);
    n = sizeof(s_sta.password);
    (void)nvs_get_str(h, "sta_pass", s_sta.password, &n);
    n = sizeof(s_sta.identity);
    (void)nvs_get_str(h, "sta_ident", s_sta.identity, &n);
    n = sizeof(s_sta.username);
    (void)nvs_get_str(h, "sta_user", s_sta.username, &n);
    n = sizeof(s_sta.anonymous);
    (void)nvs_get_str(h, "sta_anon", s_sta.anonymous, &n);
    uint8_t u8 = 0;
    if (nvs_get_u8(h, "sta_auth", &u8) == ESP_OK) s_sta.authmode = u8;
    else s_sta.authmode = NET_AUTH_AUTO;
    if (nvs_get_u8(h, "sta_eap", &u8) == ESP_OK) s_sta.eap = u8;
    if (nvs_get_u8(h, "sta_ph2", &u8) == ESP_OK) s_sta.phase2 = u8;
    if (nvs_get_u8(h, "sta_hid", &u8) == ESP_OK) s_sta.hidden = u8;
    if (nvs_get_u8(h, "sta_ent", &u8) == ESP_OK) s_sta.enterprise = u8;
    if (nvs_get_u8(h, "sta_vca", &u8) == ESP_OK) s_sta.validate_ca = u8;

    size_t ca = 0;
    if (nvs_get_blob(h, "sta_ca", NULL, &ca) == ESP_OK && ca > 0 && ca <= NET_CA_MAX) {
        char *buf = (char *)malloc(ca + 1);
        if (buf && nvs_get_blob(h, "sta_ca", buf, &ca) == ESP_OK) {
            buf[ca] = 0;
            s_ca = buf;
            s_ca_len = ca;
        } else {
            free(buf);
        }
    }

    memset(s_saved, 0, sizeof(s_saved));
    memset(s_saved_used, 0, sizeof(s_saved_used));
    size_t blob = 0;
    if (nvs_get_blob(h, "sta_saved", NULL, &blob) == ESP_OK && blob > 0) {
        size_t n = sizeof(s_saved);
        if (nvs_get_blob(h, "sta_saved", s_saved, &n) != ESP_OK)
            memset(s_saved, 0, sizeof(s_saved));
    }
    size_t usedn = sizeof(s_saved_used);
    (void)nvs_get_blob(h, "sta_used", s_saved_used, &usedn);
    nvs_close(h);
    net_seal_attach();

    s_use_seq = 0;
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (s_saved_used[i] > s_use_seq) s_use_seq = s_saved_used[i];
    }
    /* Seed the list from the legacy single-STA keys if it is empty. */
    if (s_sta.ssid[0] && saved_index(s_sta.ssid) < 0)
        remember_profile(&s_sta);
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (s_saved[i].ssid[0] && s_saved_used[i] == 0)
            s_saved_used[i] = ++s_use_seq;
    }
}

static esp_err_t save_cfg(void) {
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    const bool sealed = s_seal_state >= 1 && fk_seal_ready() && !s_seal_broken;
    nvs_set_str(h, "ap_ssid", s_ap_ssid);
    if (!sealed && !s_seal_broken) nvs_set_str(h, "ap_pass", s_ap_pass);
    nvs_set_u8(h, "ap_en", s_ap_enable ? 1 : 0);
    nvs_set_u8(h, "sta_en", s_sta_enable ? 1 : 0);
    nvs_set_str(h, "sta_ssid", s_sta.ssid);
    if (!sealed && !s_seal_broken) nvs_set_str(h, "sta_pass", s_sta.password);
    nvs_set_str(h, "sta_ident", s_sta.identity);
    nvs_set_str(h, "sta_user", s_sta.username);
    nvs_set_str(h, "sta_anon", s_sta.anonymous);
    nvs_set_u8(h, "sta_auth", s_sta.authmode);
    nvs_set_u8(h, "sta_eap", s_sta.eap);
    nvs_set_u8(h, "sta_ph2", s_sta.phase2);
    nvs_set_u8(h, "sta_hid", s_sta.hidden);
    nvs_set_u8(h, "sta_ent", s_sta.enterprise);
    nvs_set_u8(h, "sta_vca", s_sta.validate_ca);
    if (s_ca && s_ca_len)
        nvs_set_blob(h, "sta_ca", s_ca, s_ca_len);
    else
        nvs_erase_key(h, "sta_ca");
    if (sealed) {
        e = save_sealed_secrets(h);
        if (e != ESP_OK) ESP_LOGE(TAG, "wifi seal: sealed save failed %s", esp_err_to_name(e));
    } else if (!s_seal_broken) {
        nvs_set_blob(h, "sta_saved", s_saved, sizeof(s_saved));
    }
    nvs_set_blob(h, "sta_used", s_saved_used, sizeof(s_saved_used));
    esp_err_t c = nvs_commit(h);
    if (e == ESP_OK) e = c;
    nvs_close(h);
    return e;
}

esp_err_t net_mgr_sta_set_ca_cert(const char *pem, size_t len) {
    /* s_ca is only the configured copy. The buffer handed to esp_eap_client
     * (s_ca_active, which it keeps by pointer) is owned by the worker and is
     * freed only after the EAP client is cleared or reconfigured. */
    if (pem && len > NET_CA_MAX) return ESP_ERR_INVALID_SIZE;
    char *buf = NULL;
    if (pem && len) {
        buf = (char *)malloc(len + 1);
        if (!buf) return ESP_ERR_NO_MEM;
        memcpy(buf, pem, len);
        buf[len] = 0;
    }
    net_lock();
    if (s_ca) {
        wipe_str(s_ca, s_ca_len);
        free(s_ca);
        s_ca = NULL;
        s_ca_len = 0;
    }
    esp_err_t e;
    if (!buf) {
        s_sta.validate_ca = 0;
    } else {
        s_ca = buf;
        s_ca_len = len;
    }
    e = save_cfg();
    net_unlock();
    return e;
}

static void on_sntp(struct timeval *tv) {
    (void)tv;
    s_sntp_ok = true;
    int64_t now = (int64_t)time(NULL);
    if (now > 1700000000) {
        (void)totp_time_set_unix(now);
        ESP_LOGI(TAG, "SNTP synced unix=%lld", (long long)now);
    }
}

static void sntp_start(void) {
    if (esp_sntp_enabled()) {
        esp_sntp_restart();
        return;
    }
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_setservername(1, "time.google.com");
    esp_sntp_set_time_sync_notification_cb(on_sntp);
    esp_sntp_init();
    ESP_LOGI(TAG, "SNTP started");
}

/* Heap copy of the CA handed to esp_eap_client (which stores the pointer only). */
static char *s_ca_active;
static size_t s_ca_active_len;
static void ca_active_release(void) {
    if (s_ca_active) {
        wipe_str(s_ca_active, s_ca_active_len);
        free(s_ca_active);
        s_ca_active = NULL;
        s_ca_active_len = 0;
    }
}

static void enterprise_off(void) {
    esp_eap_client_clear_identity();
    esp_eap_client_clear_username();
    esp_eap_client_clear_password();
    esp_eap_client_clear_ca_cert();
    ca_active_release(); /* client no longer references it */
    if (s_ent_on) {
        (void)esp_wifi_sta_enterprise_disable();
        s_ent_on = false;
    }
}

static esp_err_t enterprise_on(void) {
    /* identity = outer EAP identity (anonymous identity if provided).
     * username = inner identity; falls back to the same value as identity. */
    const char *outer = s_sta.anonymous[0] ? s_sta.anonymous
                      : (s_sta.identity[0] ? s_sta.identity : s_sta.username);
    const char *inner = s_sta.username[0] ? s_sta.username
                      : (s_sta.identity[0] ? s_sta.identity : NULL);
    if (!outer || !outer[0] || !s_sta.password[0]) return ESP_ERR_INVALID_ARG;

    enterprise_off();
    esp_err_t e = esp_eap_client_set_identity((const unsigned char *)outer, (int)strlen(outer));
    if (e != ESP_OK) return e;
    if (inner && inner[0]) {
        e = esp_eap_client_set_username((const unsigned char *)inner, (int)strlen(inner));
        if (e != ESP_OK) return e;
    }
    e = esp_eap_client_set_password((const unsigned char *)s_sta.password, (int)strlen(s_sta.password));
    if (e != ESP_OK) return e;

    e = esp_eap_client_set_eap_methods(s_sta.eap == NET_EAP_TTLS ? ESP_EAP_TYPE_TTLS
                                                                : ESP_EAP_TYPE_PEAP);
    if (e != ESP_OK) return e;
    e = esp_eap_client_set_ttls_phase2_method(s_sta.phase2 == NET_PHASE2_PAP
                                              ? ESP_EAP_TTLS_PHASE2_PAP
                                              : ESP_EAP_TTLS_PHASE2_MSCHAPV2);
    if (e != ESP_OK) return e;

    if (s_sta.validate_ca && s_ca && s_ca_len) {
        /* enterprise_off() above cleared the client and freed the old copy. */
        char *copy = (char *)malloc(s_ca_len + 1);
        if (!copy) return ESP_ERR_NO_MEM;
        memcpy(copy, s_ca, s_ca_len);
        copy[s_ca_len] = 0;
        e = esp_eap_client_set_ca_cert((const unsigned char *)copy, (int)s_ca_len);
        if (e != ESP_OK) {
            wipe_str(copy, s_ca_len);
            free(copy);
            return e;
        }
        s_ca_active = copy;
        s_ca_active_len = s_ca_len;
    } else {
        esp_eap_client_clear_ca_cert();
        ESP_LOGW(TAG, "STA enterprise: server certificate will not be validated (weaker)");
    }

    e = esp_wifi_sta_enterprise_enable();
    if (e == ESP_OK) s_ent_on = true;
    return e;
}

static esp_err_t apply_sta_config(void) {
    if (!s_sta.ssid[0]) {
        enterprise_off();
        return ESP_OK;
    }

    wifi_config_t sta = {0};
    strncpy((char *)sta.sta.ssid, s_sta.ssid, sizeof(sta.sta.ssid) - 1);
    if (s_sta.hidden) sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.pmf_cfg.required = false;
    sta.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;

    uint8_t auth = s_sta.authmode;
    if (auth == NET_AUTH_AUTO) auth = lookup_scan_auth(s_sta.ssid);
    const bool ent = s_sta.enterprise || net_mgr_auth_is_enterprise(auth);

    if (ent) {
        sta.sta.threshold.authmode = (auth == WIFI_AUTH_WPA3_ENTERPRISE ||
                                      auth == WIFI_AUTH_WPA3_ENT_192)
            ? auth : WIFI_AUTH_WPA2_ENTERPRISE;
        if (auth == WIFI_AUTH_WPA3_ENTERPRISE || auth == WIFI_AUTH_WPA3_ENT_192)
            sta.sta.pmf_cfg.required = true;
        esp_err_t e = enterprise_on();
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "enterprise setup failed %s", esp_err_to_name(e));
            return e;
        }
    } else {
        enterprise_off();
        if (s_sta.password[0])
            strncpy((char *)sta.sta.password, s_sta.password, sizeof(sta.sta.password) - 1);
        if (auth == WIFI_AUTH_OPEN || !s_sta.password[0])
            sta.sta.threshold.authmode = WIFI_AUTH_OPEN;
        else if (auth == WIFI_AUTH_WEP)
            sta.sta.threshold.authmode = WIFI_AUTH_WEP;
        else
            sta.sta.threshold.authmode = WIFI_AUTH_WPA_PSK;
    }

    return esp_wifi_set_config(WIFI_IF_STA, &sta);
}

static esp_err_t apply_mode(void) {
    /* Keep STA up when SoftAP is off so a display-triggered scan still works. */
    wifi_mode_t mode = s_ap_enable
        ? (s_sta.ssid[0] ? WIFI_MODE_APSTA : WIFI_MODE_AP)
        : WIFI_MODE_STA;
    if (!s_sta_enable) mode = s_ap_enable ? WIFI_MODE_AP : WIFI_MODE_NULL;

    esp_err_t e = esp_wifi_set_mode(mode);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "set_mode failed %s", esp_err_to_name(e));
        return e;
    }
    if (mode == WIFI_MODE_NULL) return ESP_OK;

    wifi_config_t ap = {0};
    strncpy((char *)ap.ap.ssid, s_ap_ssid, sizeof(ap.ap.ssid) - 1);
    strncpy((char *)ap.ap.password, s_ap_pass, sizeof(ap.ap.password) - 1);
    ap.ap.ssid_len = strlen(s_ap_ssid);
    ap.ap.channel = 6;
    ap.ap.max_connection = 4;
    ap.ap.authmode = strlen(s_ap_pass) >= 8 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    if (mode == WIFI_MODE_AP || mode == WIFI_MODE_APSTA) {
        e = esp_wifi_set_config(WIFI_IF_AP, &ap);
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "AP set_config failed %s", esp_err_to_name(e));
            return e;
        }
    }

    if (mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA) {
        e = apply_sta_config();
        if (e != ESP_OK) return e;
    }
    return ESP_OK;
}

/* Web admin latency: the default WIFI_PS_MIN_MODEM wakes only every DTIM period,
 * adding 100-300 ms per round trip. Keep the radio awake (STA and AP+STA). Called after
 * every esp_wifi_start() and again on association/IP, since the driver may re-apply
 * its power-save state on connect. */
static void wifi_ps_none(void) {
    esp_err_t e = esp_wifi_set_ps(WIFI_PS_NONE);
    if (e != ESP_OK) ESP_LOGD(TAG, "set_ps(NONE) -> %s", esp_err_to_name(e));
}

/* Start the radio, or stop it fully when both STA and SoftAP are off. */
static esp_err_t radio_start_or_stop(void) {
    if (!s_sta_enable && !s_ap_enable) {
        esp_err_t st = esp_wifi_stop();
        if (st == ESP_ERR_WIFI_NOT_INIT || st == ESP_ERR_WIFI_NOT_STARTED) st = ESP_OK;
        return st;
    }
    esp_err_t st = esp_wifi_start();
    if (st != ESP_OK && st != ESP_ERR_WIFI_STATE && st != ESP_ERR_WIFI_NOT_STARTED) return st;
    wifi_ps_none();
    esp_wifi_set_max_tx_power(s_tx_power);
    return ESP_OK;
}

static void start_mdns(void) {
    static bool once;
    if (once) return;
    if (mdns_init() != ESP_OK) {
        ESP_LOGW(TAG, "mDNS init failed");
        return;
    }
    mdns_hostname_set("fidokey");
    mdns_instance_name_set("Fidokey Admin");
    mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
    once = true;
    ESP_LOGI(TAG, "mDNS http://fidokey.local");
}

static void wifi_event_body(void *arg, esp_event_base_t base, int32_t id, void *data);
static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    const bool locked = net_lock_ms(500);
    if (!locked) ESP_LOGW(TAG, "net state busy; handling Wi-Fi event unlocked");
    wifi_event_body(arg, base, id, data);
    if (locked) net_unlock();
}

static void wifi_event_body(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        /* Auto-connect is driven by the net_jobs worker (scan + best saved
         * profile). Immediate esp_wifi_connect() here raced the worker and
         * only ever retried the single current s_sta. */
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *ev = (wifi_event_sta_disconnected_t *)data;
        int reason = ev ? ev->reason : 0;
        s_sntp_ok = false;
        xEventGroupClearBits(s_wifi_eg, WIFI_CONNECTED_BIT);
        /* Reconnect on the net worker with backoff. Doing it here in a tight
         * loop (especially for WPA2-Enterprise) can stall Wi-Fi and the UI. */
        if (s_manual_hold || !s_sta_enable) {
            /* Forgotten current network or STA switched off: stay disconnected. */
            s_need_reconnect = false;
            s_need_autoconnect = false;
        } else if (s_retry < 5 && s_sta.ssid[0]) {
            s_retry++;
            s_need_reconnect = true;
            ESP_LOGW(TAG, "STA disconnect reason=%d, retry %d scheduled", reason, s_retry);
        } else {
            s_need_reconnect = false;
            mark_failed_current();
            if (has_untried_saved()) {
                s_need_autoconnect = true;
                ESP_LOGW(TAG, "STA disconnect reason=%d, trying next saved profile", reason);
            } else {
                xEventGroupSetBits(s_wifi_eg, WIFI_FAIL_BIT);
                post_notice(s_sta.enterprise ? "Enterprise Wi-Fi failed" : "Wi-Fi connection failed", true);
                s_auto_cooldown = xTaskGetTickCount() + pdMS_TO_TICKS(30000);
            }
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "STA IP " IPSTR "  (also SoftAP http://192.168.4.1  mDNS http://fidokey.local)",
                 IP2STR(&ev->ip_info.ip));
        wifi_ps_none();
        s_retry = 0;
        s_need_reconnect = false;
        s_need_autoconnect = false;
        s_failed_mask = 0;
        s_auto_cooldown = 0;
        remember_profile(&s_sta);
        (void)save_cfg();
        xEventGroupSetBits(s_wifi_eg, WIFI_CONNECTED_BIT);
        post_notice("Wi-Fi connected", false);
        /* sntp/mdns must not run inside the default event loop. */
        s_need_sntp = true;
        s_need_mdns = true;
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_START) {
        ESP_LOGI(TAG, "SoftAP up SSID=%s → http://192.168.4.1", s_ap_ssid);
        s_need_mdns = true;
    }
}


static esp_err_t do_scan_locked(net_scan_ap_t *out, int max, int *count) {
    if (!out || max <= 0 || !count) return ESP_ERR_INVALID_ARG;
    *count = 0;
    if (!s_sta_enable) return ESP_ERR_INVALID_STATE;
    wifi_mode_t mode = WIFI_MODE_NULL;
    (void)esp_wifi_get_mode(&mode);
    if (mode == WIFI_MODE_AP) {
        esp_err_t me = esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (me != ESP_OK) return me;
    }
    wifi_scan_config_t sc = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active.min = 100,
        .scan_time.active.max = 300,
    };
    esp_err_t e = esp_wifi_scan_start(&sc, true);
    if (e != ESP_OK) return e;
    uint16_t n = (uint16_t)max;
    wifi_ap_record_t *recs = calloc((size_t)max, sizeof(wifi_ap_record_t));
    if (!recs) return ESP_ERR_NO_MEM;
    e = esp_wifi_scan_get_ap_records(&n, recs);
    if (e == ESP_OK) {
        net_lock();
        s_scan_cache_count = 0;
        for (uint16_t i = 0; i < n; i++) {
            /* Copy at most 32 bytes and always terminate (a 32-byte SSID has no NUL). */
            memcpy(out[i].ssid, recs[i].ssid, NET_SSID_MAX);
            out[i].ssid[NET_SSID_MAX] = 0;
            out[i].rssi = recs[i].rssi;
            out[i].authmode = (uint8_t)recs[i].authmode;
            if (s_scan_cache_count < (int)(sizeof(s_scan_cache) / sizeof(s_scan_cache[0])))
                s_scan_cache[s_scan_cache_count++] = out[i];
        }
        *count = (int)n;
        s_scan_ready = true;
        net_unlock();
    }
    free(recs);
    return e;
}

static esp_err_t do_connect_current(void) {
    remember_profile(&s_sta);
    save_cfg();
    s_retry = 0;
    s_need_reconnect = false;
    if (s_wifi_eg) xEventGroupClearBits(s_wifi_eg, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);
    /* Drop any in-flight association before (re)configuring EAP. */
    (void)esp_wifi_disconnect();
    vTaskDelay(pdMS_TO_TICKS(80));
    esp_err_t e = apply_mode();
    if (e != ESP_OK) return e;
    e = esp_wifi_start();
    if (e != ESP_OK && e != ESP_ERR_WIFI_STATE) return e;
    wifi_ps_none();
    (void)esp_wifi_disconnect();
    vTaskDelay(pdMS_TO_TICKS(20));
    ESP_LOGI(TAG, "STA connect SSID='%s' enterprise=%d hidden=%d",
             s_sta.ssid, s_sta.enterprise, s_sta.hidden);
    return esp_wifi_connect();
}

static void do_autoconnect(void) {
    net_scan_ap_t tmp[16];
    int n = 0;
    (void)do_scan_locked(tmp, 16, &n);
    net_lock();
    net_sta_cfg_t pick;
    wipe_cfg(&pick);
    if (!pick_next_profile(&pick)) {
        post_notice("No saved Wi-Fi in range", true);
        s_auto_cooldown = xTaskGetTickCount() + pdMS_TO_TICKS(30000);
        net_unlock();
        return;
    }
    wipe_cfg(&s_sta);
    s_sta = pick;
    s_retry = 0;
    s_need_reconnect = false;
    ESP_LOGI(TAG, "auto-connect (saved network, ssid_len=%u) enterprise=%d",
             (unsigned)strnlen(s_sta.ssid, sizeof(s_sta.ssid)), s_sta.enterprise);
    esp_err_t e = do_connect_current();
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "auto-connect start failed %s", esp_err_to_name(e));
        mark_failed_current();
        if (has_untried_saved()) s_need_autoconnect = true;
        else {
            post_notice(s_sta.enterprise ? "Enterprise Wi-Fi failed" : "Wi-Fi connect failed", true);
            s_auto_cooldown = xTaskGetTickCount() + pdMS_TO_TICKS(30000);
        }
    }
    net_unlock();
}

static void net_job_task(void *arg) {
    (void)arg;
    net_job_t job;
    for (;;) {
        TickType_t wait = pdMS_TO_TICKS(250);
        if ((s_need_reconnect || s_need_autoconnect) && !s_need_sntp && !s_need_mdns)
            wait = pdMS_TO_TICKS(1200);
        if (xQueueReceive(s_job_q, &job, wait) == pdTRUE) {
            esp_err_t e = ESP_OK;
            const bool job_locked = job.type != NET_JOB_SCAN; /* scan blocks: locks internally */
            if (job_locked) net_lock();
            switch (job.type) {
            case NET_JOB_CONNECT:
                if (!s_sta_enable) {
                    wipe_cfg(&job.sta);
                    e = ESP_ERR_INVALID_STATE;
                    post_notice("Turn S3 station Wi-Fi on first", true);
                    break;
                }
                s_manual_hold = false;
                s_failed_mask = 0;
                s_need_autoconnect = false;
                s_auto_cooldown = 0;
                wipe_cfg(&s_sta);
                s_sta = job.sta;
                s_sta.ssid[NET_SSID_MAX] = 0;
                if (s_sta.enterprise || net_mgr_auth_is_enterprise(s_sta.authmode))
                    s_sta.enterprise = 1;
                e = do_connect_current();
                wipe_cfg(&job.sta);
                if (e != ESP_OK) {
                    ESP_LOGE(TAG, "connect job failed %s", esp_err_to_name(e));
                    post_notice(s_sta.enterprise ? "Enterprise Wi-Fi failed"
                                                 : "Wi-Fi connect failed", true);
                }
                break;
            case NET_JOB_DISCONNECT:
                e = esp_wifi_disconnect();
                break;
            case NET_JOB_FORGET: {
                const char *forget = job.sta.ssid[0] ? job.sta.ssid : s_sta.ssid;
                bool drop_current = false;
                if (forget[0]) {
                    for (int i = 0; i < NET_SAVED_MAX; i++) {
                        if (strcmp(s_saved[i].ssid, forget) == 0) {
                            wipe_cfg(&s_saved[i]);
                            s_saved_used[i] = 0;
                        }
                    }
                    if (strcmp(s_sta.ssid, forget) == 0) drop_current = true;
                } else {
                    drop_current = true;
                }
                wipe_cfg(&job.sta);
                if (drop_current) {
                    /* Hold off every retry/auto-connect until the user connects again. */
                    s_manual_hold = true;
                    s_retry = 5;
                    s_need_reconnect = false;
                    s_need_autoconnect = false;
                    s_auto_cooldown = 0;
                    wipe_cfg(&s_sta);
                    enterprise_off();
                    (void)esp_wifi_disconnect();
                    e = apply_mode();
                }
                save_cfg();
                break;
            }
            case NET_JOB_SCAN: {
                net_scan_ap_t tmp[16];
                int n = 0;
                e = do_scan_locked(tmp, 16, &n);
                (void)n;
                break;
            }
            case NET_JOB_AP_SET:
                if (job.ap_has_ssid && job.ap_ssid[0])
                    strncpy(s_ap_ssid, job.ap_ssid, sizeof(s_ap_ssid) - 1);
                if (job.ap_has_pass) {
                    strncpy(s_ap_pass, job.ap_pass, sizeof(s_ap_pass) - 1);
                    s_ap_pass[sizeof(s_ap_pass) - 1] = 0;
                }
                memset(job.ap_pass, 0, sizeof(job.ap_pass));
                s_ap_enable = job.ap_enable != 0;
                e = save_cfg();
                if (e == ESP_OK) e = apply_mode();
                if (e == ESP_OK) e = radio_start_or_stop();
                break;
            case NET_JOB_STA_SET:
                s_sta_enable = job.sta_enable != 0;
                if (s_sta_enable) {
                    s_manual_hold = false;
                    s_failed_mask = 0;
                    s_retry = 0;
                    e = save_cfg();
                    if (e == ESP_OK) e = apply_mode();
                    if (e == ESP_OK) e = radio_start_or_stop();
                    /* Resume the normal flow: scan + best saved profile. */
                    if (e == ESP_OK && (s_sta.ssid[0] || has_untried_saved()))
                        s_need_autoconnect = true;
                } else {
                    s_retry = 5;
                    s_need_reconnect = false;
                    s_need_autoconnect = false;
                    s_auto_cooldown = 0;
                    if (s_wifi_eg) xEventGroupClearBits(s_wifi_eg, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);
                    (void)esp_wifi_disconnect();
                    e = save_cfg();
                    if (e == ESP_OK) e = apply_mode();
                    if (e == ESP_OK) e = radio_start_or_stop();
                }
                break;
            default:
                e = ESP_ERR_INVALID_ARG;
                break;
            }
            if (job_locked) net_unlock();
            if (job.waiter) {
                job.waiter->result = e;
                xSemaphoreGive(job.waiter->done);
                net_waiter_release(job.waiter);
                job.waiter = NULL;
            }
        }
        if (s_need_sntp) {
            s_need_sntp = false;
            sntp_start();
        }
        if (s_need_mdns) {
            s_need_mdns = false;
            start_mdns();
        }
        if (s_manual_hold || !s_sta_enable) {
            s_need_reconnect = false;
            s_need_autoconnect = false;
            s_auto_cooldown = 0;
        } else if (s_need_reconnect && s_sta.ssid[0]) {
            net_lock();
            s_need_reconnect = false;
            ESP_LOGI(TAG, "STA reconnect attempt %d", s_retry);
            (void)esp_wifi_connect();
            net_unlock();
        } else if (s_need_autoconnect && !s_need_reconnect) {
            s_need_autoconnect = false;
            do_autoconnect();
        } else if (!s_need_reconnect && s_auto_cooldown &&
                   (xEventGroupGetBits(s_wifi_eg) & WIFI_CONNECTED_BIT) == 0) {
            if ((int32_t)(xTaskGetTickCount() - s_auto_cooldown) >= 0) {
                s_auto_cooldown = 0;
                s_failed_mask = 0;
                s_need_autoconnect = true;
            }
        }
    }
}

static esp_err_t post_job(net_job_t *job, TickType_t wait) {
    if (!job || !s_job_q) return ESP_ERR_INVALID_STATE;
    if (wait == 0) {
        if (xQueueSend(s_job_q, job, 0) != pdTRUE) return ESP_ERR_INVALID_STATE;
        return ESP_OK;
    }
    net_waiter_t *w = calloc(1, sizeof(*w));
    if (!w) return ESP_ERR_NO_MEM;
    w->done = xSemaphoreCreateBinary();
    if (!w->done) {
        free(w);
        return ESP_ERR_NO_MEM;
    }
    w->result = ESP_FAIL;
    w->refs = 2; /* caller + worker */
    job->waiter = w;
    if (xQueueSend(s_job_q, job, pdMS_TO_TICKS(50)) != pdTRUE) {
        job->waiter = NULL;
        vSemaphoreDelete(w->done);
        free(w); /* never queued: worker holds no reference */
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t result;
    if (xSemaphoreTake(w->done, wait) != pdTRUE) {
        result = ESP_ERR_TIMEOUT; /* worker still owns its reference and frees on completion */
    } else {
        result = w->result;
    }
    net_waiter_release(w);
    return result;
}

esp_err_t net_mgr_start(void) {
    if (s_started) return ESP_OK;
    wipe_cfg(&s_sta);
    memset(s_saved, 0, sizeof(s_saved));
    load_cfg();

    /* Unique-ish default AP if still factory name */
    if (strcmp(s_ap_ssid, DEF_AP_SSID) == 0) {
        uint8_t mac[6];
        if (esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP) == ESP_OK) {
            snprintf(s_ap_ssid, sizeof(s_ap_ssid), "Fidokey-%02X%02X", mac[4], mac[5]);
        }
    }
    {
        const char *legacy = fk_default(FK_DEF_AP_LEGACY);
        const char *legacy2 = fk_default(FK_DEF_AP_LEGACY2);
        if (!s_ap_pass[0] || (legacy && strcmp(s_ap_pass, legacy) == 0) ||
            (legacy2 && strcmp(s_ap_pass, legacy2) == 0)) {
            const char *def = fk_default(FK_DEF_AP_PASS);
            if (def) {
                strncpy(s_ap_pass, def, sizeof(s_ap_pass) - 1);
                s_ap_pass[sizeof(s_ap_pass) - 1] = 0;
                ESP_LOGW(TAG, "SoftAP password set to the default");
            } else {
                /* Defaults locked (no chip): random password, shown on the display only. */
                static const char alphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";
                uint8_t r[12];
                esp_fill_random(r, sizeof(r));
                for (int i = 0; i < 12; i++) s_ap_pass[i] = alphabet[r[i] % (sizeof(alphabet) - 1)];
                s_ap_pass[12] = 0;
                char m[96];
                snprintf(m, sizeof(m), "SoftAP password: %.12s", s_ap_pass);
                (void)uart_link_send_msg(m);
                mbedtls_platform_zeroize(m, sizeof(m));
                mbedtls_platform_zeroize(r, sizeof(r));
                ESP_LOGW(TAG, "SoftAP password generated (defaults locked); shown on the display");
            }
            save_cfg();
        }
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_ap_netif = esp_netif_create_default_wifi_ap();
    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_wifi_eg = xEventGroupCreate();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL));

    /* Weak battery / 5V-from-LiPo: lower TX before SoftAP to cut brownout risk */
    bat_status_t bat;
    battery_poll();
    battery_get(&bat);
    bool weak_rail = (bat.percent >= 0 && bat.mv > 0 && bat.mv < 3700 && !bat.usb_power);
    if (weak_rail) {
        ESP_LOGW(TAG, "weak battery %dmV — delaying WiFi 800ms, TX=8dBm", bat.mv);
        vTaskDelay(pdMS_TO_TICKS(800));
    }

    (void)apply_mode();
    /* 8 dBm (quarter-dBm units) on a weak rail, else 15 dBm — gentler than max */
    s_tx_power = weak_rail ? 32 : 60;
    ESP_ERROR_CHECK(radio_start_or_stop());
    if (!s_job_q) {
        s_job_q = xQueueCreate(4, sizeof(net_job_t));
        if (!s_job_q || xTaskCreate(net_job_task, "net_jobs", 8192, NULL, 5, NULL) != pdPASS)
            ESP_LOGE(TAG, "net worker failed to start");
    }
    s_started = true;
    if (s_sta_enable && (saved_index(s_sta.ssid) >= 0 || has_untried_saved()))
        s_need_autoconnect = true;

    ESP_LOGW(TAG, "Web admin: join WiFi '%s' → http://192.168.4.1 (default login is in docs/WIRING.md)",
             s_ap_ssid);
    return ESP_OK;
}

void net_mgr_get_status(net_status_t *out) {
    memset(out, 0, sizeof(*out));
    strncpy(out->ap_ssid, s_ap_ssid, sizeof(out->ap_ssid) - 1);
    {
        /* FIDO loop caller: short bounded wait, keep the last good copy if busy. */
        static char last_sta_ssid[NET_SSID_MAX + 1];
        if (net_lock_ms(50)) {
            memcpy(last_sta_ssid, s_sta.ssid, sizeof(last_sta_ssid));
            last_sta_ssid[NET_SSID_MAX] = 0;
            net_unlock();
        }
        strncpy(out->sta_ssid, last_sta_ssid, sizeof(out->sta_ssid) - 1);
    }
    out->sta_enabled = s_sta_enable;
    out->sntp_synced = s_sntp_ok; /* true only when SNTP itself synced (not RTC) */
    if (!s_started) return;

    wifi_mode_t mode = WIFI_MODE_NULL;
    if (esp_wifi_get_mode(&mode) != ESP_OK) return;
    out->ap_up = (mode == WIFI_MODE_AP || mode == WIFI_MODE_APSTA);
    out->sta_up = (mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA);

    if (out->ap_up && s_ap_netif) {
        esp_netif_ip_info_t ip;
        if (esp_netif_get_ip_info(s_ap_netif, &ip) == ESP_OK)
            snprintf(out->ap_ip, sizeof(out->ap_ip), IPSTR, IP2STR(&ip.ip));
        wifi_sta_list_t stas;
        if (esp_wifi_ap_get_sta_list(&stas) == ESP_OK) out->ap_clients = stas.num;
    }
    if (out->sta_up && s_sta_netif) {
        esp_netif_ip_info_t ip;
        if (esp_netif_get_ip_info(s_sta_netif, &ip) == ESP_OK && ip.ip.addr) {
            out->sta_got_ip = true;
            snprintf(out->sta_ip, sizeof(out->sta_ip), IPSTR, IP2STR(&ip.ip));
            snprintf(out->sta_gw, sizeof(out->sta_gw), IPSTR, IP2STR(&ip.gw));
        }
        /* Throttle: this status is polled every ~10 ms; the driver logs on each
         * call while disconnected. Refresh RSSI/SSID at most every 2 s. */
        static int64_t s_ap_info_last_us = -1;
        static bool s_ap_info_valid;
        static int8_t s_ap_info_rssi;
        static char s_ap_info_ssid[NET_SSID_MAX + 1];
        int64_t t_us = esp_timer_get_time();
        if (s_ap_info_last_us < 0 || t_us - s_ap_info_last_us >= 2000000LL) {
            s_ap_info_last_us = t_us;
            wifi_ap_record_t ap;
            s_ap_info_valid = esp_wifi_sta_get_ap_info(&ap) == ESP_OK;
            if (s_ap_info_valid) {
                s_ap_info_rssi = ap.rssi;
                memcpy(s_ap_info_ssid, ap.ssid, NET_SSID_MAX);
                s_ap_info_ssid[NET_SSID_MAX] = 0;
            }
        }
        if (s_ap_info_valid) {
            out->rssi = s_ap_info_rssi;
            if (s_ap_info_ssid[0])
                strncpy(out->sta_ssid, s_ap_info_ssid, sizeof(out->sta_ssid) - 1);
        }
    }
}

esp_err_t net_mgr_wifi_scan(net_scan_ap_t *out, int max, int *count) {
    if (!out || max <= 0 || !count) return ESP_ERR_INVALID_ARG;
    *count = 0;
    net_job_t job = {0};
    job.type = NET_JOB_SCAN;
    /* Wait on the caller (HTTP), never on the FIDO main loop. */
    esp_err_t e = post_job(&job, pdMS_TO_TICKS(12000));
    if (e != ESP_OK) return e;
    net_lock();
    int n = s_scan_cache_count;
    if (n > max) n = max;
    memcpy(out, s_scan_cache, (size_t)n * sizeof(net_scan_ap_t));
    net_unlock();
    *count = n;
    /* Do not clear s_scan_ready here: the display consumes it via net_mgr_take_scan. */
    return ESP_OK;
}

esp_err_t net_mgr_request_scan(void) {
    net_job_t job = {0};
    job.type = NET_JOB_SCAN;
    return post_job(&job, 0);
}

bool net_mgr_take_scan(net_scan_ap_t *out, int max, int *count) {
    if (!s_scan_ready) return false;
    if (!net_lock_ms(50)) return false; /* FIDO loop: try again next pass */
    if (out && count && max > 0) {
        int n = s_scan_cache_count;
        if (n > max) n = max;
        memcpy(out, s_scan_cache, (size_t)n * sizeof(net_scan_ap_t));
        *count = n;
    }
    s_scan_ready = false;
    net_unlock();
    return true;
}

bool net_mgr_take_notice(char *msg, size_t msg_len, bool *err) {
    portENTER_CRITICAL(&s_notice_lock);
    if (!s_notice_ready) {
        portEXIT_CRITICAL(&s_notice_lock);
        return false;
    }
    if (msg && msg_len) {
        strncpy(msg, s_notice, msg_len - 1);
        msg[msg_len - 1] = 0;
    }
    if (err) *err = s_notice_err != 0;
    s_notice_ready = 0;
    portEXIT_CRITICAL(&s_notice_lock);
    return true;
}

esp_err_t net_mgr_sta_connect_cfg(const net_sta_cfg_t *cfg) {
    if (!cfg || !cfg->ssid[0] || strlen(cfg->ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
    net_sta_cfg_t filled = *cfg;
    filled.ssid[NET_SSID_MAX] = 0;
    if (net_lock_ms(500)) {
        (void)fill_missing_from_saved(&filled);
        net_unlock();
    }
    if (filled.enterprise || net_mgr_auth_is_enterprise(filled.authmode)) {
        filled.enterprise = 1;
        if (!filled.password[0] || (!filled.identity[0] && !filled.username[0])) {
            wipe_cfg(&filled);
            return ESP_ERR_INVALID_ARG;
        }
    }
    net_job_t job = {0};
    job.type = NET_JOB_CONNECT;
    job.sta = filled;
    job.sta.ssid[NET_SSID_MAX] = 0;
    job.sta.password[NET_PASS_MAX] = 0;
    if (job.sta.enterprise || net_mgr_auth_is_enterprise(job.sta.authmode))
        job.sta.enterprise = 1;
    wipe_cfg(&filled);
    /* Queue and return immediately so the FIDO/UART loop stays alive. */
    return post_job(&job, 0);
}

esp_err_t net_mgr_sta_connect(const char *ssid, const char *pass) {
    net_sta_cfg_t cfg;
    wipe_cfg(&cfg);
    if (!ssid || !ssid[0] || strlen(ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
    strncpy(cfg.ssid, ssid, sizeof(cfg.ssid) - 1);
    if (pass) strncpy(cfg.password, pass, sizeof(cfg.password) - 1);
    cfg.authmode = NET_AUTH_AUTO;
    uint8_t scanned = lookup_scan_auth(cfg.ssid);
    if (scanned != NET_AUTH_AUTO) {
        cfg.authmode = scanned;
        cfg.enterprise = net_mgr_auth_is_enterprise(scanned) ? 1 : 0;
    } else if (!cfg.password[0]) {
        cfg.authmode = WIFI_AUTH_OPEN;
    }
    return net_mgr_sta_connect_cfg(&cfg);
}

esp_err_t net_mgr_sta_disconnect(void) {
    net_job_t job = {0};
    job.type = NET_JOB_DISCONNECT;
    return post_job(&job, 0);
}

esp_err_t net_mgr_sta_forget(void) {
    net_job_t job = {0};
    job.type = NET_JOB_FORGET;
    return post_job(&job, pdMS_TO_TICKS(2000));
}

esp_err_t net_mgr_sta_forget_ssid(const char *ssid) {
    if (!ssid || !ssid[0]) return net_mgr_sta_forget();
    if (strlen(ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
    net_job_t job = {0};
    job.type = NET_JOB_FORGET;
    strncpy(job.sta.ssid, ssid, sizeof(job.sta.ssid) - 1);
    return post_job(&job, 0);
}

static int net_mgr_get_saved_locked(net_saved_info_t *out, int max);
int net_mgr_get_saved(net_saved_info_t *out, int max) {
    if (!out || max <= 0) return 0;
    /* Called from the FIDO loop: bounded wait, serve the last snapshot if busy. */
    static net_saved_info_t cache[NET_SAVED_MAX];
    static int cache_n;
    if (net_lock_ms(50)) {
        cache_n = net_mgr_get_saved_locked(cache, NET_SAVED_MAX);
        net_unlock();
    }
    int r = cache_n < max ? cache_n : max;
    memcpy(out, cache, (size_t)r * sizeof(net_saved_info_t));
    return r;
}
static int net_mgr_get_saved_locked(net_saved_info_t *out, int max) {
    int idx[NET_SAVED_MAX];
    int n = 0;
    for (int i = 0; i < NET_SAVED_MAX; i++) {
        if (s_saved[i].ssid[0]) idx[n++] = i;
    }
    for (int a = 0; a < n; a++) {
        for (int b = a + 1; b < n; b++) {
            if (s_saved_used[idx[b]] > s_saved_used[idx[a]]) {
                int t = idx[a];
                idx[a] = idx[b];
                idx[b] = t;
            }
        }
    }
    bool got_ip = s_wifi_eg &&
                  (xEventGroupGetBits(s_wifi_eg) & WIFI_CONNECTED_BIT) != 0;
    int count = 0;
    for (int k = 0; k < n && count < max; k++) {
        int i = idx[k];
        memset(&out[count], 0, sizeof(out[count]));
        memcpy(out[count].ssid, s_saved[i].ssid, sizeof(out[count].ssid));
        out[count].authmode = s_saved[i].authmode;
        out[count].enterprise = s_saved[i].enterprise ||
                                net_mgr_auth_is_enterprise(s_saved[i].authmode);
        out[count].connected = (got_ip && s_sta.ssid[0] &&
                                strcmp(s_saved[i].ssid, s_sta.ssid) == 0) ? 1 : 0;
        count++;
    }
    return count;
}

esp_err_t net_mgr_ap_set(const char *ssid, const char *pass, bool enable) {
    if (ssid && ssid[0] && strlen(ssid) > NET_SSID_MAX) return ESP_ERR_INVALID_ARG;
    if (pass && pass[0] && strlen(pass) < 8) return ESP_ERR_INVALID_ARG;
    net_job_t job = {0};
    job.type = NET_JOB_AP_SET;
    job.ap_enable = enable ? 1 : 0;
    if (ssid && ssid[0]) {
        strncpy(job.ap_ssid, ssid, sizeof(job.ap_ssid) - 1);
        job.ap_has_ssid = 1;
    }
    if (pass) {
        strncpy(job.ap_pass, pass, sizeof(job.ap_pass) - 1);
        job.ap_has_pass = 1;
    }
    return post_job(&job, 0);
}

esp_err_t net_mgr_sta_enable(bool enable) {
    net_job_t job = {0};
    job.type = NET_JOB_STA_SET;
    job.sta_enable = enable ? 1 : 0;
    return post_job(&job, 0);
}

bool net_mgr_sta_enabled(void) {
    return s_sta_enable;
}

esp_err_t net_mgr_ap_set_pass(const char *pass) {
    if (!pass || strlen(pass) < 8 || strlen(pass) > NET_PASS_MAX) return ESP_ERR_INVALID_ARG;
    return net_mgr_ap_set(NULL, pass, s_ap_enable);
}

esp_err_t net_mgr_sntp_resync(void) {
    /* Called from the httpd task: let the net worker start SNTP. */
    s_sntp_ok = false;
    s_need_sntp = true;
    return ESP_OK;
}

bool net_mgr_sntp_ok(void) { return s_sntp_ok; }
