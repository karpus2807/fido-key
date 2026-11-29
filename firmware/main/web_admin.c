#include "web_admin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "admin_store.h"
#include "battery.h"
#include "ds3231.h"
#include "ble_ctrl.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "fido_pin.h"
#include "net_mgr.h"
#include "totp.h"

static const char *TAG = "web";
static httpd_handle_t s_srv;
static httpd_handle_t s_srv_ssl;

extern const char web_admin_html_start[] asm("_binary_web_admin_html_start");
extern const char web_admin_html_end[] asm("_binary_web_admin_html_end");
extern const char jsqr_min_js_start[] asm("_binary_jsQR_min_js_start");
extern const char jsqr_min_js_end[] asm("_binary_jsQR_min_js_end");
extern const unsigned char servercert_pem_start[] asm("_binary_servercert_pem_start");
extern const unsigned char servercert_pem_end[] asm("_binary_servercert_pem_end");
extern const unsigned char prvtkey_pem_start[] asm("_binary_prvtkey_pem_start");
extern const unsigned char prvtkey_pem_end[] asm("_binary_prvtkey_pem_end");

static bool extract_sid(httpd_req_t *req, char *sid, size_t sid_len) {
    size_t len = httpd_req_get_hdr_value_len(req, "Cookie") + 1;
    if (len <= 1 || len > 512) return false;
    char *buf = malloc(len);
    if (!buf) return false;
    if (httpd_req_get_hdr_value_str(req, "Cookie", buf, len) != ESP_OK) {
        free(buf);
        return false;
    }
    bool ok = false;
    char *p = strstr(buf, "sid=");
    if (p) {
        p += 4;
        size_t n = 0;
        while (p[n] && p[n] != ';' && p[n] != ' ' && n + 1 < sid_len) {
            sid[n] = p[n];
            n++;
        }
        sid[n] = 0;
        ok = (n == 32);
    }
    free(buf);
    return ok;
}

static bool require_auth(httpd_req_t *req) {
    char sid[40];
    if (!extract_sid(req, sid, sizeof(sid)) || !admin_session_valid(sid)) {
        httpd_resp_set_status(req, "401 Unauthorized");
        httpd_resp_set_type(req, "application/json");
        httpd_resp_sendstr(req, "{\"ok\":false,\"error\":\"auth\"}");
        return false;
    }
    admin_session_touch(sid);
    return true;
}

static esp_err_t send_json(httpd_req_t *req, const char *json) {
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

static esp_err_t read_body(httpd_req_t *req, char *buf, size_t buf_len) {
    int total = req->content_len;
    if (total < 0 || (size_t)total >= buf_len) return ESP_ERR_INVALID_SIZE;
    int got = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf + got, total - got);
        if (r <= 0) return ESP_FAIL;
        got += r;
    }
    buf[got] = 0;
    return ESP_OK;
}

/* Minimal JSON string field extractor: "key":"value" or "key":true/number */
static bool json_str(const char *body, const char *key, char *out, size_t out_len) {
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ') p++;
    if (*p != '"') return false;
    p++;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < out_len) {
        if (*p == '\\' && p[1]) p++;
        out[n++] = *p++;
    }
    out[n] = 0;
    return true;
}

static bool json_bool(const char *body, const char *key, bool *out) {
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ') p++;
    if (!strncmp(p, "true", 4)) { *out = true; return true; }
    if (!strncmp(p, "false", 5)) { *out = false; return true; }
    return false;
}

static bool json_int(const char *body, const char *key, long long *out) {
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ') p++;
    *out = atoll(p);
    return true;
}

static esp_err_t root_get(httpd_req_t *req) {
    const size_t len = (size_t)(web_admin_html_end - web_admin_html_start);
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, web_admin_html_start, len);
}

static esp_err_t jsqr_get(httpd_req_t *req) {
    const size_t len = (size_t)(jsqr_min_js_end - jsqr_min_js_start);
    httpd_resp_set_type(req, "application/javascript");
    httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
    return httpd_resp_send(req, jsqr_min_js_start, len);
}

static esp_err_t api_login(httpd_req_t *req) {
    char body[256];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char user[32] = {0}, pass[80] = {0};
    json_str(body, "user", user, sizeof(user));
    json_str(body, "pass", pass, sizeof(pass));
    if (!admin_check_login(user, pass))
        return send_json(req, "{\"ok\":false,\"error\":\"bad credentials\"}");
    char sid[40];
    if (!admin_session_create(sid, sizeof(sid)))
        return send_json(req, "{\"ok\":false,\"error\":\"session\"}");
    char cookie[80];
    snprintf(cookie, sizeof(cookie), "sid=%s; Path=/; HttpOnly; SameSite=Strict", sid);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_logout(httpd_req_t *req) {
    char sid[40];
    if (extract_sid(req, sid, sizeof(sid))) admin_session_destroy(sid);
    httpd_resp_set_hdr(req, "Set-Cookie", "sid=; Path=/; Max-Age=0");
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_status(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    net_status_t net;
    ble_status_t ble;
    bat_status_t bat;
    battery_poll();
    net_mgr_get_status(&net);
    ble_ctrl_get_status(&ble);
    battery_get(&bat);
    char buf[900];
    snprintf(buf, sizeof(buf),
             "{\"ok\":true,\"default_admin\":%s,\"time_set\":%s,\"unix\":%lld,\"sntp\":%s,"
             "\"rtc\":%s,\"rtc_osf\":%s,\"rtc_status\":\"%s\","
             "\"pin_set\":%s,\"pin_retries\":%u,\"otp_count\":%d,"
             "\"battery\":{\"percent\":%d,\"mv\":%d,\"state\":\"%s\",\"usb_power\":%s,\"max17048\":%s},"
             "\"wifi\":{\"ap_up\":%s,\"ap_ssid\":\"%s\",\"ap_ip\":\"%s\","
             "\"sta_up\":%s,\"sta_got_ip\":%s,\"sta_ssid\":\"%s\",\"sta_ip\":\"%s\",\"rssi\":%d},"
             "\"ble\":{\"enabled\":%s,\"advertising\":%s,\"connected\":%s,\"name\":\"%s\",\"addr\":\"%s\"}}",
             admin_is_default_password() ? "true" : "false",
             totp_time_is_set() ? "true" : "false",
             (long long)totp_time_unix(),
             net_mgr_sntp_ok() ? "true" : "false",
             ds3231_ready() ? "true" : "false",
             ds3231_osf_set() ? "true" : "false",
             ds3231_cell_status(),
             fp_lab_pin_is_set() ? "true" : "false",
             (unsigned)fp_lab_pin_retries(),
             totp_store_count(),
             bat.percent, bat.mv, battery_state_str(bat.state),
             bat.usb_power ? "true" : "false",
             bat.max17048 ? "true" : "false",
             net.ap_up ? "true" : "false", net.ap_ssid, net.ap_ip,
             net.sta_up ? "true" : "false", net.sta_got_ip ? "true" : "false",
             net.sta_ssid, net.sta_ip, (int)net.rssi,
             ble.enabled ? "true" : "false", ble.advertising ? "true" : "false",
             ble.connected ? "true" : "false", ble.name, ble.addr);
    return send_json(req, buf);
}

static esp_err_t api_admin_pass(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[256];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char oldp[80] = {0}, newp[80] = {0};
    json_str(body, "old", oldp, sizeof(oldp));
    json_str(body, "pass", newp, sizeof(newp));
    esp_err_t e = admin_change_password(oldp, newp);
    if (e == ESP_ERR_INVALID_STATE) return send_json(req, "{\"ok\":false,\"error\":\"wrong current password\"}");
    if (e == ESP_ERR_INVALID_ARG) return send_json(req, "{\"ok\":false,\"error\":\"password 4-64 chars\"}");
    if (e != ESP_OK) return send_json(req, "{\"ok\":false,\"error\":\"fail\"}");
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_wifi_scan(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    net_scan_ap_t aps[16];
    int n = 0;
    esp_err_t e = net_mgr_wifi_scan(aps, 16, &n);
    if (e != ESP_OK) return send_json(req, "{\"ok\":false,\"error\":\"scan failed\",\"aps\":[]}");
    /* Build JSON */
    char *buf = malloc(2048);
    if (!buf) return send_json(req, "{\"ok\":false,\"error\":\"oom\"}");
    size_t off = 0;
    off += snprintf(buf + off, 2048 - off, "{\"ok\":true,\"aps\":[");
    for (int i = 0; i < n; i++) {
        /* Escape quotes in ssid crudely */
        char ssid[40];
        size_t j = 0;
        for (const char *p = aps[i].ssid; *p && j + 1 < sizeof(ssid); p++) {
            if (*p == '"' || *p == '\\') continue;
            ssid[j++] = *p;
        }
        ssid[j] = 0;
        off += snprintf(buf + off, 2048 - off, "%s{\"ssid\":\"%s\",\"rssi\":%d,\"auth\":%u}",
                        i ? "," : "", ssid, (int)aps[i].rssi, (unsigned)aps[i].authmode);
        if (off > 1900) break;
    }
    snprintf(buf + off, 2048 - off, "]}");
    esp_err_t r = send_json(req, buf);
    free(buf);
    return r;
}

static esp_err_t api_wifi_connect(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[192];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char ssid[33] = {0}, pass[65] = {0};
    json_str(body, "ssid", ssid, sizeof(ssid));
    json_str(body, "pass", pass, sizeof(pass));
    esp_err_t e = net_mgr_sta_connect(ssid, pass);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"connect\"}");
}

static esp_err_t api_wifi_disconnect(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    net_mgr_sta_disconnect();
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_wifi_forget(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    net_mgr_sta_forget();
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_wifi_ap(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[192];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char ssid[33] = {0}, pass[65] = {0};
    bool en = true;
    json_str(body, "ssid", ssid, sizeof(ssid));
    json_str(body, "pass", pass, sizeof(pass));
    json_bool(body, "enable", &en);
    esp_err_t e = net_mgr_ap_set(ssid[0] ? ssid : NULL, pass[0] ? pass : NULL, en);
    if (e == ESP_ERR_INVALID_ARG)
        return send_json(req, "{\"ok\":false,\"error\":\"AP password must be >=8 chars\"}");
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"fail\"}");
}

static esp_err_t api_ble_enable(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[64];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    bool on = false;
    json_bool(body, "on", &on);
    esp_err_t e = ble_ctrl_enable(on);
    if (e == ESP_ERR_NOT_SUPPORTED)
        return send_json(req, "{\"ok\":false,\"error\":\"BLE not in build\"}");
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"fail\"}");
}

static esp_err_t api_ble_adv(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[64];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    bool on = false;
    json_bool(body, "on", &on);
    esp_err_t e = ble_ctrl_advertise(on);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"fail\"}");
}

static esp_err_t api_ble_name(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[96];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char name[32] = {0};
    json_str(body, "name", name, sizeof(name));
    esp_err_t e = ble_ctrl_set_name(name);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"bad name\"}");
}

static esp_err_t api_time_sync(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    net_mgr_sntp_resync();
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_time_set(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[64];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    long long u = 0;
    json_int(body, "unix", &u);
    esp_err_t e = totp_time_set_unix(u);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"bad time\"}");
}

static esp_err_t api_pin_set(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[128];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char pin[80] = {0};
    json_str(body, "pin", pin, sizeof(pin));
    esp_err_t e = fp_lab_set_pin(pin);
    if (e == ESP_ERR_INVALID_STATE) return send_json(req, "{\"ok\":false,\"error\":\"PIN already set\"}");
    if (e == ESP_ERR_INVALID_ARG) return send_json(req, "{\"ok\":false,\"error\":\"PIN must be >=12 UTF-8 chars\"}");
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"fail\"}");
}

static esp_err_t api_pin_change(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[192];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char oldp[80] = {0}, pin[80] = {0};
    json_str(body, "old", oldp, sizeof(oldp));
    json_str(body, "pin", pin, sizeof(pin));
    esp_err_t e = fp_lab_change_pin(oldp, pin);
    if (e == ESP_ERR_INVALID_ARG) return send_json(req, "{\"ok\":false,\"error\":\"policy or wrong PIN\"}");
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"fail\"}");
}

static esp_err_t api_otp_list(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    const size_t cap = 4096;
    char *buf = malloc(cap);
    if (!buf) return send_json(req, "{\"ok\":false}");
    size_t off = 0;
    bool first = true;
    int64_t now = totp_time_unix();
    off += snprintf(buf + off, cap - off, "{\"ok\":true,\"max\":%d,\"accounts\":[", TOTP_MAX_ACCOUNTS);
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        totp_account_t a;
        if (!totp_store_get(i, &a)) continue;
        char piece[256];
        if (a.kind == OTP_KIND_HOTP) {
            int code = hotp_code(&a);
            snprintf(piece, sizeof(piece),
                     "%s{\"i\":%d,\"kind\":\"HOTP\",\"name\":\"%s\",\"code\":\"%06d\",\"counter\":%llu}",
                     first ? "" : ",", i, a.name, code, (unsigned long long)a.counter);
        } else if (totp_time_is_set()) {
            int code = totp_code_now(&a, now);
            int left = totp_seconds_left(now);
            snprintf(piece, sizeof(piece),
                     "%s{\"i\":%d,\"kind\":\"TOTP\",\"name\":\"%s\",\"code\":\"%06d\",\"left\":%d}",
                     first ? "" : ",", i, a.name, code, left);
        } else {
            snprintf(piece, sizeof(piece),
                     "%s{\"i\":%d,\"kind\":\"TOTP\",\"name\":\"%s\",\"code\":null}",
                     first ? "" : ",", i, a.name);
        }
        if (off + strlen(piece) + 8 >= cap) break;
        off += snprintf(buf + off, cap - off, "%s", piece);
        first = false;
    }
    snprintf(buf + off, cap - off, "]}");
    esp_err_t r = send_json(req, buf);
    free(buf);
    return r;
}

static esp_err_t api_otp_add(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[256];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false,\"error\":\"body\"}");
    char kind[8] = {0}, name[24] = {0}, secret[128] = {0};
    long long ctr = 0;
    json_str(body, "kind", kind, sizeof(kind));
    json_str(body, "name", name, sizeof(name));
    json_str(body, "secret", secret, sizeof(secret));
    json_int(body, "counter", &ctr);
    esp_err_t e;
    if (!strcmp(kind, "hotp")) e = hotp_store_add(name, secret, (uint64_t)ctr);
    else e = totp_store_add(name, secret);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"add failed\"}");
}

static esp_err_t api_otp_del(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[64];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false}");
    long long i = 0;
    json_int(body, "i", &i);
    esp_err_t e = totp_store_del((int)i);
    return send_json(req, e == ESP_OK ? "{\"ok\":true}" : "{\"ok\":false}");
}

static esp_err_t api_otp_clear(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    totp_store_clear();
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t api_otp_hotp_next(httpd_req_t *req) {
    if (!require_auth(req)) return ESP_OK;
    char body[64];
    if (read_body(req, body, sizeof(body)) != ESP_OK)
        return send_json(req, "{\"ok\":false}");
    long long i = 0;
    json_int(body, "i", &i);
    int code = hotp_advance((int)i);
    if (code < 0) return send_json(req, "{\"ok\":false}");
    char buf[64];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"code\":\"%06d\"}", code);
    return send_json(req, buf);
}

static void register_routes(httpd_handle_t srv) {
#define ROUTE(uri_, method_, handler_) do { \
    httpd_uri_t u = { .uri = uri_, .method = method_, .handler = handler_, .user_ctx = NULL }; \
    ESP_ERROR_CHECK(httpd_register_uri_handler(srv, &u)); \
} while (0)
    ROUTE("/", HTTP_GET, root_get);
    ROUTE("/jsQR.min.js", HTTP_GET, jsqr_get);
    ROUTE("/api/login", HTTP_POST, api_login);
    ROUTE("/api/logout", HTTP_POST, api_logout);
    ROUTE("/api/status", HTTP_GET, api_status);
    ROUTE("/api/admin/password", HTTP_POST, api_admin_pass);
    ROUTE("/api/wifi/scan", HTTP_GET, api_wifi_scan);
    ROUTE("/api/wifi/connect", HTTP_POST, api_wifi_connect);
    ROUTE("/api/wifi/disconnect", HTTP_POST, api_wifi_disconnect);
    ROUTE("/api/wifi/forget", HTTP_POST, api_wifi_forget);
    ROUTE("/api/wifi/ap", HTTP_POST, api_wifi_ap);
    ROUTE("/api/ble/enable", HTTP_POST, api_ble_enable);
    ROUTE("/api/ble/advertise", HTTP_POST, api_ble_adv);
    ROUTE("/api/ble/name", HTTP_POST, api_ble_name);
    ROUTE("/api/time/sync", HTTP_POST, api_time_sync);
    ROUTE("/api/time/set", HTTP_POST, api_time_set);
    ROUTE("/api/pin/set", HTTP_POST, api_pin_set);
    ROUTE("/api/pin/change", HTTP_POST, api_pin_change);
    ROUTE("/api/otp", HTTP_GET, api_otp_list);
    ROUTE("/api/otp/add", HTTP_POST, api_otp_add);
    ROUTE("/api/otp/del", HTTP_POST, api_otp_del);
    ROUTE("/api/otp/clear", HTTP_POST, api_otp_clear);
    ROUTE("/api/otp/hotp_next", HTTP_POST, api_otp_hotp_next);
#undef ROUTE
}

esp_err_t web_admin_start(void) {
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = 80;
    cfg.max_uri_handlers = 32;
    cfg.stack_size = 8192;
    cfg.lru_purge_enable = true;

    esp_err_t e = httpd_start(&s_srv, &cfg);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed %s", esp_err_to_name(e));
        return e;
    }
    register_routes(s_srv);
    ESP_LOGI(TAG, "admin HTTP on :80");

    /* HTTPS for browser camera (Firefox/Chrome need secure context) */
    httpd_ssl_config_t ssl = HTTPD_SSL_CONFIG_DEFAULT();
    ssl.httpd.max_uri_handlers = 32;
    ssl.httpd.stack_size = 10240;
    ssl.httpd.lru_purge_enable = true;
    /* EMBED_TXTFILES adds a trailing NUL; mbedtls PEM parse requires it in len. */
    ssl.servercert = servercert_pem_start;
    ssl.servercert_len = (size_t)(servercert_pem_end - servercert_pem_start);
    ssl.prvtkey_pem = prvtkey_pem_start;
    ssl.prvtkey_len = (size_t)(prvtkey_pem_end - prvtkey_pem_start);
    if (ssl.servercert_len == 0 || ssl.prvtkey_len == 0 ||
        ssl.servercert[ssl.servercert_len - 1] != '\0' ||
        ssl.prvtkey_pem[ssl.prvtkey_len - 1] != '\0') {
        ESP_LOGE(TAG, "TLS PEM missing NUL terminator");
    }

    e = httpd_ssl_start(&s_srv_ssl, &ssl);
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "HTTPS start failed (%s) — camera may need upload/paste on HTTP",
                 esp_err_to_name(e));
        return ESP_OK; /* HTTP still works */
    }
    register_routes(s_srv_ssl);
    ESP_LOGW(TAG, "admin HTTPS on :443 (accept self-signed cert for camera QR)");
    return ESP_OK;
}
