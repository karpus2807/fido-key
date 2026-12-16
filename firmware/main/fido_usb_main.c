/*
 * ESP32-S3 USB-FIDO2 LAB + TOTP + SoftAP/STA web admin + UART display.
 * Version 0.7: CTAP2, clientPIN, TOTP, web admin. The TFT display is the UI.
 * NFC (PN532) deferred — drivers kept in tree for a future genuine module.
 * Experimental research firmware; do not use for production accounts.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_check.h"
#include "esp_log.h"
#include "mbedtls/platform_util.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "driver/gpio.h"
#include "bootloader_random.h"
#include "nvs_flash.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "class/hid/hid_device.h"
#include "ctaphid.h"
#include "ctapble.h"
#include "ble_hid.h"
#include "diag.h"
#include "fido_crypto.h"
#include "fido_pin.h"
#include "totp.h"
#include "ota_update.h"
#include "nvs_stagea.h"
#include "atecc.h"
#include "fk_secure.h"
#include "i2c_bus.h"
#include "admin_store.h"
#include "battery.h"
#include "net_mgr.h"
#include "ble_ctrl.h"
#include "uart_link.h"
#include "led_ctrl.h"
#include "factory_reset.h"
#include "web_admin.h"
#include "otp_kbd.h"
#include "ds3231.h"
#include "cJSON.h"
#include "sdkconfig.h"

static const char *TAG = "fido_lab";
static net_scan_ap_t s_wifi_aps[5];
static int s_wifi_ap_count;
static char s_display_notice[96];
static bool s_display_notice_err;
static uint32_t s_display_notice_id; /* bumped per new notice (never 0 once set) */
static bool s_pin_custom;
static void pin_custom_refresh(void);

#if defined(CONFIG_FIDO_BOARD_FIDOKEY)
#define PIN_USER_PRESENCE ((gpio_num_t)CONFIG_FIDOKEY_UP_GPIO)
#if CONFIG_FIDOKEY_UP_ACTIVE_HIGH
#define UP_PRESSED_LEVEL 1
#else
#define UP_PRESSED_LEVEL 0
#endif
#elif defined(CONFIG_FIDO_BOARD_ATOMS3U)
#define PIN_USER_PRESENCE GPIO_NUM_41
#define UP_PRESSED_LEVEL 0
#else
#define PIN_USER_PRESENCE GPIO_NUM_0
#define UP_PRESSED_LEVEL 0
#endif

#define LONG_PRESS_MS   1200u
#define MEDIUM_PRESS_MS  550u

static QueueHandle_t usb_incoming;

static const uint8_t fido_report_desc[]={
    0x06,0xd0,0xf1,
    0x09,0x01,
    0xa1,0x01,
    0x09,0x20,
    0x15,0x00,
    0x26,0xff,0x00,
    0x75,0x08,
    0x95,0x40,
    0x81,0x02,
    0x09,0x21,
    0x75,0x08,
    0x95,0x40,
    0x91,0x02,
    0xc0
};

/* Boot keyboard report descriptor (TinyUSB helper). */
static const uint8_t kbd_report_desc[] = {
    TUD_HID_REPORT_DESC_KEYBOARD()
};

#define ITF_NUM_FIDO 0
#define ITF_NUM_KBD  1
#define EPNUM_FIDO_OUT 0x01
#define EPNUM_FIDO_IN  0x81
#define EPNUM_KBD_IN   0x82

#define CONFIG_DESC_LEN (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_HID_DESC_LEN)
static const uint8_t fido_config_desc[]={
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, CONFIG_DESC_LEN, 0x00, 100),
    /* FIDO CTAP HID */
    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_FIDO, 0, HID_ITF_PROTOCOL_NONE,
                             sizeof(fido_report_desc), EPNUM_FIDO_OUT, EPNUM_FIDO_IN, 64, 5),
    /* Keyboard for TOTP/HOTP auto-type */
    TUD_HID_DESCRIPTOR(ITF_NUM_KBD, 0, HID_ITF_PROTOCOL_KEYBOARD,
                       sizeof(kbd_report_desc), EPNUM_KBD_IN, 8, 10)
};

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
    if (instance == ITF_NUM_KBD) return kbd_report_desc;
    return fido_report_desc;
}
uint16_t tud_hid_get_report_cb(uint8_t instance,uint8_t report_id,
                               hid_report_type_t report_type,uint8_t *buffer,uint16_t reqlen) {
    (void)instance;(void)report_id;(void)report_type;(void)buffer;(void)reqlen;
    return 0;
}
void tud_hid_set_report_cb(uint8_t instance,uint8_t report_id,
                           hid_report_type_t report_type,uint8_t const *buffer,uint16_t bufsize) {
    (void)report_type;
    if (instance != ITF_NUM_FIDO) return;
    if (report_id!=0 || bufsize!=CTAPHID_FRAME_SIZE || !usb_incoming) return;
    (void)xQueueSend(usb_incoming,buffer,0);
}

static uint32_t rnd32(void *ctx) {
    (void)ctx;
    return esp_random();
}

static int totp_display_code(const totp_account_t *acc) {
    if (!acc) return -1;
    if (acc->kind == OTP_KIND_HOTP) return hotp_code(acc);
    if (!totp_time_is_set()) return -1;
    return totp_code_now(acc, totp_time_unix());
}

static const ctaphid_t *hid_usb_for_status;   /* USB CTAPHID instance (set in app_main) */
/* SUR-61: net/BLE status snapshot, refreshed at most every 250 ms (or on a
 * forced update) instead of on every 10 ms main-loop pass. USB/HID handling
 * does not depend on it. */
#define STATUS_READ_MS 250u
static net_status_t s_net_snap;
static ble_status_t s_ble_snap;
static uint32_t s_snap_ms;
static bool s_snap_valid;
static void refresh_status_snap(uint32_t now_ms, bool force) {
    if (!force && s_snap_valid && (uint32_t)(now_ms - s_snap_ms) < STATUS_READ_MS) return;
    net_mgr_get_status(&s_net_snap);
    ble_ctrl_get_status(&s_ble_snap);
    s_snap_ms = now_ms;
    s_snap_valid = true;
}

/* SUR-65: up to 30 accounts go in one status frame (unchanged format). More
 * than 30 are paged, ACC_PAGE per frame, with "acc_off"/"acc_tot" so the
 * display can merge them; each page waits until the previous frame left. */
#define ACC_SINGLE_MAX 30
#define ACC_PAGE 20
static int s_acc_page_next = -1;      /* next page offset (in used-account order) */
static bool s_last_frame_had_acc;
static bool s_force_pending;

static void update_display_status(ctaphid_t *hid, bool usb, uint32_t now_ms, bool force) {
    static bool s_waiting;
    static uint32_t s_wait_since;
    if (s_last_frame_had_acc && uart_link_status_pending()) {
        /* Do not overwrite an unsent account page; give up after 500 ms so a
         * stalled/absent UART task can never stop status updates. */
        if (!s_waiting) { s_waiting = true; s_wait_since = now_ms; }
        if ((uint32_t)(now_ms - s_wait_since) < 500u) {
            if (force) s_force_pending = true;
            return;
        }
    }
    s_waiting = false;
    if (s_force_pending) { force = true; s_force_pending = false; }
    static uint32_t last_update;
    static bool last_usb, last_pending, last_wifi, last_sta, last_ble, last_ble_en, last_ble_adv, last_ble_scan;
    static int last_ap_clients, last_ble_count, last_pair_mode;
    static uint32_t last_ble_seq;
    static int64_t last_otp_window = -1;
    static uint32_t last_lbl_rev = 0xFFFFFFFFu;
    static int last_otp_count = -1;

    net_status_t net;
    ble_status_t ble;
    bat_status_t bat;
    refresh_status_snap(now_ms, force);
    net = s_net_snap;
    ble = s_ble_snap;

    ctaphid_t *bh = ble_hid_ctaphid();
    const bool bh_pending = !(hid && hid->waiting_for_touch) && bh && bh->waiting_for_touch;
    if (bh_pending) hid = bh;   /* show the BLE-HID request like a USB one */
    const bool usb_pending = hid && hid->waiting_for_touch;
    const bool ble_pending = !usb_pending && ctapble_waiting_for_touch();
    bool pending = usb_pending || ble_pending;
    /* Boot unlock: the display shows its lock screen while "locked". */
    const bool locked = fp_lab_pin_is_set() && !fc_is_unlocked();
    const ctaphid_t *uh = hid_usb_for_status;
    const bool unlock_wait = (uh && uh->waiting_for_unlock) || (bh && bh->waiting_for_unlock) ||
                             ctapble_waiting_for_unlock();
    static bool last_locked, last_unlock_wait;
    bool wifi = net.ap_up || net.sta_got_ip;
    const int64_t now_unix = totp_time_is_set() ? totp_time_unix() : 0;
    const int64_t otp_window = now_unix > 0 ? (now_unix / TOTP_PERIOD_SEC) : -1;
    const bool otp_roll = (otp_window != last_otp_window);
    const int otp_count_now = totp_store_count();
    const uint32_t lbl_rev_now = totp_store_label_rev();
    const bool accounts_dirty = (otp_count_now != last_otp_count) || (lbl_rev_now != last_lbl_rev);
    if (!force && !otp_roll && !accounts_dirty && s_acc_page_next < 0 && last_update && last_usb == usb &&
        last_pending == pending && last_locked == locked && last_unlock_wait == unlock_wait &&
        last_wifi == wifi && last_sta == net.sta_got_ip && last_ap_clients == net.ap_clients &&
        last_ble == ble.connected && last_ble_en == ble.enabled && last_ble_adv == ble.advertising &&
        last_ble_scan == ble.scanning && last_ble_count == ble.conn_count &&
        last_pair_mode == (int)ble.pair_mode && last_ble_seq == ble.seq &&
        (uint32_t)(now_ms - last_update) < 750u) return;
    last_update = now_ms;
    const bool accounts_req = force || otp_roll || accounts_dirty;
    if (accounts_req) s_acc_page_next = 0;
    const bool include_accounts = s_acc_page_next >= 0;
    if (accounts_req) {
        last_otp_window = otp_window;
        last_lbl_rev = lbl_rev_now;
        last_otp_count = otp_count_now;
    }
    battery_poll();
    battery_get(&bat);
    last_usb = usb;
    last_pending = pending;
    if (locked != last_locked || !last_update) ESP_LOGI(TAG, "FIDO key %s", locked ? "LOCKED (unlock on display)" : "unlocked");
    last_locked = locked;
    last_unlock_wait = unlock_wait;
    last_wifi = wifi;
    last_sta = net.sta_got_ip;
    last_ap_clients = net.ap_clients;
    last_ble = ble.connected;
    last_ble_en = ble.enabled;
    last_ble_adv = ble.advertising;
    last_ble_scan = ble.scanning;
    last_ble_count = ble.conn_count;
    last_pair_mode = (int)ble.pair_mode;
    last_ble_seq = ble.seq;
    /* Same display approval for both transports (USB has priority). */
    uint8_t operation = usb_pending ? hid->buffer[0] : (ble_pending ? ctapble_pending_op() : 0);
    uint32_t nonce = usb_pending ? hid->approval_nonce : (ble_pending ? ctapble_approval_nonce() : 0);
    uint32_t started = usb_pending ? hid->started_ms : (ble_pending ? ctapble_started_ms() : now_ms);
    int elapsed = pending ? (int)((uint32_t)(now_ms - started) / 1000u) : 0;

    cJSON *root = cJSON_CreateObject();
    if (!root) return;
    cJSON_AddStringToObject(root, "fw", "0.7");
    /* "uptime" and "display_link" were dropped: the display filtered them out anyway. */
    cJSON_AddBoolToObject(root, "usb", usb);
    cJSON_AddBoolToObject(root, "ble", ble.connected);
    cJSON_AddBoolToObject(root, "ble_enabled", ble.enabled);
    cJSON_AddBoolToObject(root, "ble_adv", ble.advertising);
    cJSON_AddBoolToObject(root, "ble_scan", ble.scanning);
    cJSON_AddNumberToObject(root, "ble_count", ble.conn_count);
    cJSON_AddBoolToObject(root, "wifi", net.ap_up || net.sta_got_ip);
    cJSON_AddBoolToObject(root, "sntp", net.sntp_synced);
    cJSON_AddBoolToObject(root, "rtc", ds3231_ready());
    cJSON_AddBoolToObject(root, "rtc_ok", ds3231_ready() && !ds3231_osf_set());
    cJSON_AddBoolToObject(root, "nfc", false);
    cJSON_AddNumberToObject(root, "otp_count", totp_store_count());
    cJSON_AddBoolToObject(root, "type_enter", otp_kbd_enter_enabled());
    cJSON_AddBoolToObject(root, "pin_set", fp_lab_pin_is_set());
    cJSON_AddBoolToObject(root, "pin_custom", s_pin_custom);
    cJSON_AddNumberToObject(root, "pin_retries", fp_lab_pin_retries());
    cJSON_AddBoolToObject(root, "locked", locked);
    cJSON_AddBoolToObject(root, "unlock_wait", unlock_wait);
    cJSON_AddNumberToObject(root, "time", totp_time_is_set() ? (double)totp_time_unix() : 0);
    {
        cJSON *sej = cJSON_AddObjectToObject(root, "atecc");
        if (sej) {
            cJSON_AddBoolToObject(sej, "present", atecc_ready());
            /* Lock bytes are read by atecc_init() before the main loop sends the
             * first status frame, so "locked" is valid from the very first frame. */
            cJSON_AddBoolToObject(sej, "locked", atecc_config_locked() && atecc_data_locked());
            cJSON_AddBoolToObject(sej, "provisioned", fk_chip_provisioned());
        }
    }

    cJSON *batj = cJSON_AddObjectToObject(root, "bat");
    if (batj) {
        cJSON_AddNumberToObject(batj, "pct", bat.percent);
        cJSON_AddNumberToObject(batj, "mv", bat.mv);
        cJSON_AddStringToObject(batj, "state", battery_state_str(bat.state));
        cJSON_AddBoolToObject(batj, "usb", bat.usb_power);
        cJSON_AddBoolToObject(batj, "gauge", bat.max17048);
        /* Explicit: a usable cell reading exists (gauge or ADC in range). */
        cJSON_AddBoolToObject(batj, "present", bat.ready && bat.percent >= 0);
    }

    cJSON *req = cJSON_AddObjectToObject(root, "request");
    if (req) {
        cJSON_AddBoolToObject(req, "pending", pending);
        cJSON_AddNumberToObject(req, "op", operation);
        cJSON_AddNumberToObject(req, "nonce", nonce);
        cJSON_AddNumberToObject(req, "age", elapsed);
    }

    cJSON *netj = cJSON_AddObjectToObject(root, "net");
    if (netj) {
        const char *ip = net.sta_got_ip ? net.sta_ip : net.ap_ip;
        cJSON_AddBoolToObject(netj, "ap", net.ap_up);
        cJSON_AddBoolToObject(netj, "sta", net.sta_got_ip);
        /* SUR-61: "connecting" only when station mode is enabled, the radio is in STA
         * mode and not yet associated. A saved SSID alone is not "on". */
        cJSON_AddBoolToObject(netj, "sta_on", net.sta_enabled && net.sta_up && net.sta_ssid[0] != 0);
        cJSON_AddBoolToObject(netj, "sta_en", net.sta_enabled);
        cJSON_AddNumberToObject(netj, "ap_clients", net.ap_clients);
        cJSON_AddStringToObject(netj, "ip", ip ? ip : "");
        cJSON_AddStringToObject(netj, "sta_ssid", net.sta_ssid);
        cJSON_AddStringToObject(netj, "sta_ip", net.sta_ip);
        cJSON_AddStringToObject(netj, "sta_gw", net.sta_gw);
        cJSON_AddStringToObject(netj, "ap_ssid", net.ap_ssid);
        cJSON_AddStringToObject(netj, "ap_ip", net.ap_ip);
        cJSON_AddNumberToObject(netj, "rssi", net.rssi);
    }

    cJSON *networks = cJSON_AddArrayToObject(root, "networks");
    for (int i = 0; networks && i < s_wifi_ap_count; ++i) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        cJSON_AddStringToObject(item, "ssid", s_wifi_aps[i].ssid);
        cJSON_AddNumberToObject(item, "rssi", s_wifi_aps[i].rssi);
        cJSON_AddBoolToObject(item, "secure", s_wifi_aps[i].authmode != 0);
        cJSON_AddNumberToObject(item, "auth", s_wifi_aps[i].authmode);
        cJSON_AddBoolToObject(item, "enterprise",
                             net_mgr_auth_is_enterprise(s_wifi_aps[i].authmode));
        cJSON_AddItemToArray(networks, item);
    }

    cJSON *saved_wifi = cJSON_AddArrayToObject(root, "saved_wifi");
    net_saved_info_t saved[NET_SAVED_MAX];
    int saved_count = net_mgr_get_saved(saved, NET_SAVED_MAX);
    for (int i = 0; saved_wifi && i < saved_count; ++i) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        cJSON_AddStringToObject(item, "ssid", saved[i].ssid);
        cJSON_AddNumberToObject(item, "auth", saved[i].authmode);
        cJSON_AddBoolToObject(item, "enterprise", saved[i].enterprise != 0);
        cJSON_AddBoolToObject(item, "connected", saved[i].connected != 0);
        cJSON_AddItemToArray(saved_wifi, item);
    }

    cJSON *ble_devices = cJSON_AddArrayToObject(root, "ble_devices");
    ble_scan_dev_t scanned[BLE_CTRL_SCAN_MAX];
    int scan_count = 0;
    ble_ctrl_get_scan(scanned, BLE_CTRL_SCAN_MAX, &scan_count);
    for (int i = 0; ble_devices && i < scan_count; ++i) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        cJSON_AddStringToObject(item, "name", scanned[i].name);
        cJSON_AddStringToObject(item, "addr", scanned[i].addr);
        cJSON_AddNumberToObject(item, "rssi", scanned[i].rssi);
        cJSON_AddItemToArray(ble_devices, item);
    }

    cJSON *ble_peers = cJSON_AddArrayToObject(root, "ble_peers");
    for (int i = 0; ble_peers && i < ble.conn_count && i < BLE_CTRL_MAX_CONN; ++i) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        cJSON_AddStringToObject(item, "name", ble.peers[i].name);
        cJSON_AddStringToObject(item, "addr", ble.peers[i].addr);
        cJSON_AddItemToArray(ble_peers, item);
    }

    cJSON *ble_bonds = cJSON_AddArrayToObject(root, "ble_bonds");
    ble_named_dev_t bonds[BLE_CTRL_BOND_MAX];
    int bond_count = 0;
    ble_ctrl_get_bonds(bonds, BLE_CTRL_BOND_MAX, &bond_count);
    for (int i = 0; ble_bonds && i < bond_count; ++i) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        cJSON_AddStringToObject(item, "name", bonds[i].name);
        cJSON_AddStringToObject(item, "addr", bonds[i].addr);
        cJSON_AddBoolToObject(item, "connected", bonds[i].connected != 0);
        cJSON_AddItemToArray(ble_bonds, item);
    }

    cJSON *pair = cJSON_AddObjectToObject(root, "ble_pair");
    if (pair) {
        const char *mode = "none";
        if (ble.pair_mode == BLE_PAIR_CONFIRM) mode = "confirm";
        else if (ble.pair_mode == BLE_PAIR_DISPLAY) mode = "display";
        else if (ble.pair_mode == BLE_PAIR_ENTRY) mode = "entry";
        cJSON_AddBoolToObject(pair, "pending", ble.pair_mode != BLE_PAIR_NONE);
        cJSON_AddStringToObject(pair, "mode", mode);
        if (ble.pair_mode == BLE_PAIR_CONFIRM || ble.pair_mode == BLE_PAIR_DISPLAY)
            cJSON_AddNumberToObject(pair, "passkey", ble.passkey);
        cJSON_AddStringToObject(pair, "addr", ble.pair_addr);
        cJSON_AddStringToObject(pair, "name", ble.pair_name);
    }

    if (s_display_notice[0]) {
        cJSON_AddStringToObject(root, "notice", s_display_notice);
        cJSON_AddBoolToObject(root, "notice_err", s_display_notice_err);
        /* Same id on every resend of this frame: the display toasts it once. */
        cJSON_AddNumberToObject(root, "notice_id", s_display_notice_id);
        s_display_notice[0] = 0;
    }

    if (include_accounts) {
        cJSON *accounts = cJSON_AddArrayToObject(root, "accounts");
        const bool paged = otp_count_now > ACC_SINGLE_MAX;
        const int page_start = paged ? s_acc_page_next : 0;
        const int page_max = paged ? ACC_PAGE : TOTP_MAX_ACCOUNTS;
        int added = 0, used_seen = 0;
        for (int i = 0; accounts && i < TOTP_MAX_ACCOUNTS && added < page_max; ++i) {
            totp_account_t acc;
            if (!totp_store_get(i, &acc)) continue;
            if (used_seen++ < page_start) { mbedtls_platform_zeroize(&acc, sizeof(acc)); continue; }
            cJSON *item = cJSON_CreateObject();
            if (!item) break;
            totp_label_t lbl;
            memset(&lbl, 0, sizeof(lbl));
            (void)totp_store_get_label(i, &lbl);
            char heading[128];
            totp_format_heading(&acc, &lbl, heading, sizeof(heading));
            /* Display builds "issuer · account" itself; send the combined heading
             * only as a fallback so 30 long names stay well under LINK_STATUS. */
            if (lbl.issuer[0] || lbl.account[0]) {
                if (lbl.issuer[0]) cJSON_AddStringToObject(item, "iss", lbl.issuer);
                if (lbl.account[0]) cJSON_AddStringToObject(item, "acc", lbl.account);
            } else {
                cJSON_AddStringToObject(item, "name", heading[0] ? heading : acc.name);
            }
            cJSON_AddNumberToObject(item, "idx", i);
            cJSON_AddStringToObject(item, "kind", acc.kind == OTP_KIND_HOTP ? "hotp" : "totp");
            cJSON_AddNumberToObject(item, "dig", lbl.digits ? lbl.digits : 6);
            cJSON_AddNumberToObject(item, "per", acc.kind == OTP_KIND_HOTP ? 0 : (lbl.period ? lbl.period : 30));
            cJSON_AddStringToObject(item, "alg", "SHA1");
            int code = totp_display_code(&acc);
            if (code >= 0) {
                char digits[8];
                snprintf(digits, sizeof(digits), "%06d", code % 1000000);
                cJSON_AddStringToObject(item, "otp", digits);
            } else {
                cJSON_AddNullToObject(item, "otp");
            }
            cJSON_AddItemToArray(accounts, item);
            added++;
            mbedtls_platform_zeroize(&acc, sizeof(acc));
        }
        if (paged) {
            cJSON_AddNumberToObject(root, "acc_off", page_start);
            cJSON_AddNumberToObject(root, "acc_tot", otp_count_now);
            const int next_off = page_start + added;
            s_acc_page_next = (added > 0 && next_off < otp_count_now) ? next_off : -1;
        } else {
            s_acc_page_next = -1;
        }
    }

    char *json = cJSON_PrintUnformatted(root);
    if (!json) { cJSON_Delete(root); return; }
    cJSON_Delete(root);
    size_t jlen = strlen(json);
    if (include_accounts) {
        ESP_LOGD(TAG, "display status %u B (accounts+codes)", (unsigned)jlen);
    }
    esp_err_t st = uart_link_set_status(json);
    s_last_frame_had_acc = include_accounts && st == ESP_OK;
    if (st != ESP_OK) s_acc_page_next = -1;
    if (st != ESP_OK) {
        ESP_LOGW(TAG, "display status drop %s len=%u", esp_err_to_name(st), (unsigned)jlen);
    }
    cJSON_free(json);
}

static bool any_waiting(const ctaphid_t *usb) {
    const ctaphid_t *bh = ble_hid_ctaphid();
    return (usb && (usb->waiting_for_touch || usb->waiting_for_unlock)) ||
           (bh && (bh->waiting_for_touch || bh->waiting_for_unlock)) ||
           ctapble_waiting_for_touch() || ctapble_waiting_for_unlock();
}

static void usb_send(const uint8_t frame[CTAPHID_FRAME_SIZE],void *ctx) {
    (void)ctx;
    if (!tud_mounted()) return;
    for (unsigned retry=0;retry<1500 && tud_mounted();retry++) {
        if (tud_hid_n_ready(ITF_NUM_FIDO) &&
            tud_hid_n_report(ITF_NUM_FIDO, 0, frame, CTAPHID_FRAME_SIZE)) return;
        TickType_t d = pdMS_TO_TICKS(1);
        vTaskDelay(d ? d : 1); /* at least one tick (100 Hz tick gives 0 otherwise) */
    }
    ESP_LOGW(TAG,"USB TX timeout: host disconnected or busy");
}

static bool s_otp_mode;
static int s_otp_index;

static void display_notice(const char *text, bool is_error) {
    if (!text) return;
    strncpy(s_display_notice, text, sizeof(s_display_notice) - 1);
    s_display_notice[sizeof(s_display_notice) - 1] = 0;
    s_display_notice_err = is_error;
    if (++s_display_notice_id == 0) s_display_notice_id = 1;
    led_ctrl_notify();
}

static int otp_first_index(void) {
    totp_account_t a;
    for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
        if (totp_store_get(i, &a)) return i;
    }
    return 0;
}

static void otp_next_account(void) {
    totp_account_t a;
    for (int k = 1; k <= TOTP_MAX_ACCOUNTS; k++) {
        int i = (s_otp_index + k) % TOTP_MAX_ACCOUNTS;
        if (totp_store_get(i, &a)) {
            s_otp_index = i;
            return;
        }
    }
}

/* Medium-press in OTP mode: queue auto-type of the current account. */
static void otp_autosubmit(void) {
    if (!otp_kbd_request(s_otp_index)) {
        ESP_LOGW(TAG, "OTP type: request refused (busy, rate-limited, or missing)");
    }
}

/* The lab default PIN comes from the encrypted defaults blob (fk_secure.h); NULL while
 * the blob is locked (chip not provisioned or missing). */
static const char *fido_default_pin(void) { return fk_default(FK_DEF_FIDO_PIN); }

/* Custom PIN = a PIN is configured AND it is not the lab default.
 * Checked by trial-unwrapping the stored record with the default PIN's hash:
 * no retry decrement, no unlock state change. */
/* Set path from the default state: first-time set if no PIN, else change from the default. */
static esp_err_t set_pin_from_lab_default(const char *new_pin) {
    if (!fp_lab_pin_is_set()) return fp_lab_set_pin(new_pin);
    /* Non-mutating trial unwraps pick the current default (new or previous), so a wrong
     * guess never costs a PIN retry. */
    const char *def = fido_default_pin();
    const char *old = fk_default(FK_DEF_FIDO_LEGACY_PIN);
    const char *cur = (def && fp_lab_pin_matches(def)) ? def : (old && fp_lab_pin_matches(old)) ? old : NULL;
    if (!cur) return ESP_ERR_INVALID_STATE;
    return fp_lab_change_pin(cur, new_pin);
}

/* Custom = the user has set their own PIN. Read from the persisted NVS flag
 * fido_lab/pin_custom (cheap). It is written:
 *   0 when the firmware installs the lab default (first boot / after a wipe),
 *   1 after a successful display Set/Change or CTAP setPIN/changePIN,
 *   once, in the background, for a legacy device with no flag: a slow (~5 s
 *   PBKDF2) trial unwrap with the default PIN hash. That check is non-mutating:
 *   no retry decrement and no unlock-state change. */
static void pin_custom_refresh(void) {
    int v = fp_lab_custom_get();
    s_pin_custom = fp_lab_pin_is_set() && v == 1;
}

static void pin_custom_probe_task(void *arg) {
    (void)arg;
    const char *def = fido_default_pin();
    const char *old = fk_default(FK_DEF_FIDO_LEGACY_PIN);
    bool custom = !((def && fp_lab_pin_matches(def)) || (old && fp_lab_pin_matches(old)));
    fp_lab_custom_set(custom);
    s_pin_custom = custom;
    ESP_LOGI(TAG, "FIDO PIN state probed: %s", custom ? "custom" : "lab default");
    vTaskDelete(NULL);
}


/* ---- Display PIN worker (keeps the FIDO loop responsive) ----
 * PIN change, boot unlock (PBKDF2 ~seconds) and lock all run here so the main
 * loop keeps sending CTAPHID keepalives and never blocks on fc_state_lock. */
enum { PIN_JOB_CHANGE = 0, PIN_JOB_UNLOCK = 1, PIN_JOB_LOCK = 2 };
typedef struct { uint8_t kind; char old_pin[73]; char new_pin[73]; } pin_job_t;
typedef struct { uint8_t kind; esp_err_t err; } pin_res_t;
static QueueHandle_t s_pin_job_q;
static QueueHandle_t s_pin_res_q;
static void pin_worker_task(void *arg) {
    (void)arg;
    pin_job_t job;
    for (;;) {
        if (xQueueReceive(s_pin_job_q, &job, portMAX_DELAY) == pdTRUE) {
            pin_res_t r = {.kind = job.kind, .err = ESP_OK};
            if (job.kind == PIN_JOB_UNLOCK) r.err = fp_lab_unlock(job.new_pin);
            else if (job.kind == PIN_JOB_LOCK) fp_lab_lock();
            else r.err = fp_lab_change_pin(job.old_pin, job.new_pin);
            mbedtls_platform_zeroize(&job, sizeof(job));
            (void)xQueueSend(s_pin_res_q, &r, portMAX_DELAY);
        }
    }
}
static bool pin_worker_submit(uint8_t kind, const char *old_pin, const char *new_pin) {
    if (!s_pin_job_q) {
        s_pin_job_q = xQueueCreate(1, sizeof(pin_job_t));
        s_pin_res_q = xQueueCreate(1, sizeof(pin_res_t));
        if (!s_pin_job_q || !s_pin_res_q) return false;
        if (xTaskCreate(pin_worker_task, "pin_worker", 8192, NULL, 4, NULL) != pdPASS) return false;
    }
    pin_job_t job;
    memset(&job, 0, sizeof(job));
    job.kind = kind;
    if (old_pin) strncpy(job.old_pin, old_pin, sizeof(job.old_pin) - 1);
    if (new_pin) strncpy(job.new_pin, new_pin, sizeof(job.new_pin) - 1);
    bool ok = xQueueSend(s_pin_job_q, &job, 0) == pdTRUE;
    mbedtls_platform_zeroize(&job, sizeof(job));
    return ok;
}
static bool pin_worker_take_result(pin_res_t *r) {
    if (!s_pin_res_q) return false;
    return xQueueReceive(s_pin_res_q, r, 0) == pdTRUE;
}

void app_main(void) {
    ota_update_boot_check();   /* SUR-65: slot/state log + app-level rollback */
    esp_reset_reason_t rr = esp_reset_reason();
    ESP_LOGW(TAG, "reset reason=%d (1=power 3=SW 9=brownout 14=USB)", (int)rr);
    if (rr == ESP_RST_BROWNOUT) {
        ESP_LOGE(TAG, "BROWNOUT: LiPo on 5V pin is too weak for WiFi — use 3.3V LDO or 5V boost");
    }

    /* Clock displayed in India IST. TOTP still uses Unix/UTC internally. */
    setenv("TZ", "IST-5:30", 1);
    tzset();

    gpio_config_t button={
        .pin_bit_mask=1ULL<<PIN_USER_PRESENCE,
        .mode=GPIO_MODE_INPUT,
#if UP_PRESSED_LEVEL == 1
        .pull_up_en=GPIO_PULLUP_DISABLE,
        .pull_down_en=GPIO_PULLDOWN_ENABLE,
#else
        .pull_up_en=GPIO_PULLUP_ENABLE,
        .pull_down_en=GPIO_PULLDOWN_DISABLE,
#endif
        .intr_type=GPIO_INTR_DISABLE
    };
    ESP_ERROR_CHECK(gpio_config(&button));
    ESP_LOGI(TAG, "UP touch I/O GPIO%d active_%s",
             (int)PIN_USER_PRESENCE, UP_PRESSED_LEVEL ? "high" : "low");

    usb_incoming=xQueueCreate(32,CTAPHID_FRAME_SIZE);
    if (!usb_incoming) {ESP_LOGE(TAG,"Out of memory for USB RX");abort();}

    bootloader_random_enable();
    /* nvs_flash may already be inited by fc_init; ensure base partition ready first */
    /* NVS holds the root key, PIN and OTP secrets: it is NEVER erased automatically.
     * Only an explicit user-triggered factory reset (factory_reset.c) may erase it. */
    /* Stage A: encrypted NVS (HMAC) plus the one-time verified copy from the
     * plaintext partitions. Must run before anything else opens NVS. */
    esp_err_t nvs_e = nvs_stagea_init();
    if (nvs_e != ESP_OK) {
        ESP_LOGE(TAG, "NVS init failed (%s); NOT erasing, retrying once", esp_err_to_name(nvs_e));
        vTaskDelay(pdMS_TO_TICKS(200));
        nvs_e = nvs_stagea_init();
    }
    if (nvs_e != ESP_OK) {
        /* Safe halt: no FIDO/TOTP/web, no writes, NVS contents left intact for recovery. */
        for (;;) {
            ESP_LOGE(TAG, "NVS unavailable (%s): FIDO operations halted, NVS left untouched; "
                          "reflash a fixed firmware or recover the partition manually",
                     esp_err_to_name(nvs_e));
            vTaskDelay(pdMS_TO_TICKS(5000));
        }
    }

    /* Bring the display UART up early so a factory-reset BOOT hold can blink the LED. */
    if (uart_link_init() != ESP_OK) ESP_LOGW(TAG, "UART display link init failed");
    /* Start watching BOOT only after the display UART is up, so the countdown
     * frames are not sent into an uninitialised link. */
    factory_reset_start();
    factory_reset_boot_confirm();

    /* NFC: pn532_*.c kept for future genuine PN532 — no boot probe (clone HW-147C unsuitable). */
    ESP_LOGI(TAG, "NFC deferred (await real PN532)");

    if (battery_init() != ESP_OK) ESP_LOGW(TAG, "battery monitor init failed");

    /* Read-only I2C0 scan (ATECC608B 0x60, DS3231 0x68, EEPROM 0x57) on the shared bus. */
    (void)i2c_bus_scan(i2c_bus0_get(), "I2C0 SDA21/SCL47");

    if (ds3231_init() == ESP_OK) {
        if (ds3231_apply_to_system() != ESP_OK)
            ESP_LOGW(TAG, "CMOS present but no valid time yet (wait for Wi‑Fi/SNTP)");
    } else {
        ESP_LOGW(TAG, "DS3231 not available");
    }

    /* Secure element detection only (read-only: no lock/write/genkey). */
    if (atecc_init() != ESP_OK) ESP_LOGW(TAG, "ATECC608B not available");
    fk_secure_init();   /* chip-derived keys + defaults blob; never writes the chip */

    if(!fc_init()){
        ESP_LOGE(TAG,"NVS error: secrets are NOT erased automatically");
        abort();
    }
    fp_init();
    ESP_ERROR_CHECK(totp_store_init());
    if (otp_kbd_init() != ESP_OK) ESP_LOGW(TAG, "OTP keyboard task failed");
    ESP_ERROR_CHECK(admin_store_init());

    /* Default / migrate FIDO clientPIN (lab) */
    if (!fp_lab_pin_is_set() && !fido_default_pin()) {
        ESP_LOGW(TAG, "no FIDO PIN and the defaults are locked: set a PIN from the display or the browser");
    } else if (!fp_lab_pin_is_set()) {
        if (fp_lab_set_pin(fido_default_pin()) == ESP_OK) {
            fp_lab_custom_set(false);
            ESP_LOGW(TAG, "FIDO PIN set to the lab default; change it before real use");
        }
        else
            ESP_LOGE(TAG, "failed to set default FIDO PIN");
    }
    /* Legacy-PIN migration on every boot removed: it ran PBKDF2 each boot and,
     * now that fp_lab_change_pin counts retries, a wrong "old" PIN would burn a
     * retry per boot. The stored PIN is left exactly as it is. */

    if (fp_lab_pin_is_set() && fp_lab_custom_get() < 0) {
        ESP_LOGI(TAG, "FIDO PIN state unknown; probing in background");
        if (xTaskCreate(pin_custom_probe_task, "pin_probe", 4096, NULL, 1, NULL) != pdPASS)
            ESP_LOGW(TAG, "PIN probe task failed to start");
    } else {
        pin_custom_refresh();
        ESP_LOGI(TAG, "FIDO PIN state: %s", s_pin_custom ? "custom" : "lab default");
    }

    if (net_mgr_start() != ESP_OK) ESP_LOGW(TAG, "WiFi/net start failed");
    else if (web_admin_start() != ESP_OK) ESP_LOGW(TAG, "web admin start failed");
    ota_update_start_health_timer();
    ctapble_init();
    ble_hid_init();
    if (ble_ctrl_init() != ESP_OK) ESP_LOGW(TAG, "BLE init failed");
    else ESP_LOGI(TAG, "BLE stack ready (off until enabled)");
    ctaphid_t hid;
    ctaphid_init(&hid,usb_send,rnd32,NULL);
    hid_usb_for_status = &hid;

    tinyusb_config_t cfg=TINYUSB_DEFAULT_CONFIG();
    cfg.descriptor.full_speed_config=fido_config_desc;
    ESP_ERROR_CHECK(tinyusb_driver_install(&cfg));
    ESP_LOGW(TAG, "LAB ONLY: FIDO2 + TOTP + WebAdmin (v0.7)");

    uint8_t rx[CTAPHID_FRAME_SIZE];
    bool was_pressed=(gpio_get_level(PIN_USER_PRESENCE)==UP_PRESSED_LEVEL);
    uint32_t press_start_ms=0;
    bool long_fired=false;
    bool was_usb=false;

    while (true) {
        uint32_t now=(uint32_t)(esp_timer_get_time()/1000);
        {
            static uint32_t last_heap_ms;
            if (!last_heap_ms || (uint32_t)(now - last_heap_ms) >= 5000u) {
                last_heap_ms = now;
                ble_status_t hb;
                ble_ctrl_get_status(&hb);
                ESP_LOGI(TAG, "heap int=%u min_int=%u maxblk=%u psram=%u ble_on=%d adv=%d conns=%d",
                         (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                         (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                         (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
                         (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                         (int)hb.enabled, (int)hb.advertising, (int)hb.conn_count);
            }
        }
        {
            static bool diag_done;
            if (!diag_done && now > 60000u) { diag_done = true; diag_log_mem("60s"); }
        }
        bool usb=tud_mounted() && !tud_suspended();   /* mounted stays true after the cable is pulled */
        bool usb_changed = (usb != was_usb);
        was_usb = usb;
        update_display_status(&hid, usb, now, usb_changed);
        {
            static bat_status_t led_bat;
            static uint32_t led_bat_ms;
            if (!led_bat_ms || (uint32_t)(now - led_bat_ms) >= STATUS_READ_MS) {
                led_bat_ms = now ? now : 1;
                battery_get(&led_bat);
            }
            const bool ble_pairing = s_ble_snap.pair_mode != BLE_PAIR_NONE;
            const bool battery_low = led_bat.percent >= 0 && led_bat.percent <= 15 &&
                                     led_bat.state == BAT_DISCHARGING;
            led_ctrl_update(any_waiting(&hid), ble_pairing, battery_low, now);
        }
        ble_ctrl_poll();

        if (xQueueReceive(usb_incoming,rx,pdMS_TO_TICKS(10))==pdTRUE) {
            ctaphid_receive(&hid,rx,now);
        }
        ctaphid_tick(&hid,now);
        ctapble_poll(now);   /* BLE FIDO requests: same engine, one at a time */
        ble_hid_poll(now);   /* BLE HID (HOGP) CTAPHID: like a second USB key */

        uint32_t display_nonce = 0;
        if (uart_link_take_approval(&display_nonce)) {
            if (ctaphid_touch_for_nonce(&hid, display_nonce, now))
                ESP_LOGI(TAG, "UART display approved nonce=%lu", (unsigned long)display_nonce);
            else if (ble_hid_ctaphid() && ctaphid_touch_for_nonce(ble_hid_ctaphid(), display_nonce, now))
                ESP_LOGI(TAG, "UART display approved BLE-HID nonce=%lu", (unsigned long)display_nonce);
            else if (display_nonce && ctapble_touch_for_nonce(display_nonce, now))
                ESP_LOGI(TAG, "UART display approved BLE nonce=%lu", (unsigned long)display_nonce);
            else
                ESP_LOGW(TAG, "stale UART approval nonce=%lu", (unsigned long)display_nonce);
        }
        if (uart_link_take_rejection(&display_nonce)) {
            if (ctaphid_reject_for_nonce(&hid, display_nonce))
                ESP_LOGI(TAG, "UART display rejected nonce=%lu", (unsigned long)display_nonce);
            else if (ble_hid_ctaphid() && ctaphid_reject_for_nonce(ble_hid_ctaphid(), display_nonce))
                ESP_LOGI(TAG, "UART display rejected BLE-HID nonce=%lu", (unsigned long)display_nonce);
            else if (ctapble_reject_for_nonce(display_nonce))
                ESP_LOGI(TAG, "UART display rejected BLE nonce=%lu", (unsigned long)display_nonce);
            else
                ESP_LOGW(TAG, "stale UART rejection nonce=%lu", (unsigned long)display_nonce);
        }
        bool display_enabled = false;
        if (uart_link_take_wifi(&display_enabled)) {
            esp_err_t e = net_mgr_ap_set(NULL, NULL, display_enabled);
            ESP_LOGI(TAG, "display set SoftAP %d result=%d", display_enabled, e);
            if (e != ESP_OK) display_notice("Could not change the S3 hotspot", true);
            update_display_status(&hid, usb, now, true);
        }
        if (uart_link_take_sta(&display_enabled)) {
            esp_err_t e = net_mgr_sta_enable(display_enabled);
            ESP_LOGI(TAG, "display set station Wi-Fi %d result=%d", display_enabled, e);
            if (e != ESP_OK) display_notice("Could not change S3 station Wi-Fi", true);
            update_display_status(&hid, usb, now, true);
        }
        {
            char ap_pass[NET_PASS_MAX + 1];
            mbedtls_platform_zeroize(ap_pass, sizeof(ap_pass));
            if (uart_link_take_ap_pass(ap_pass, sizeof(ap_pass))) {
                esp_err_t e = net_mgr_ap_set_pass(ap_pass);
                mbedtls_platform_zeroize(ap_pass, sizeof(ap_pass));
                ESP_LOGI(TAG, "display SoftAP password update result=%d", e);
                display_notice(e == ESP_OK ? "S3 SoftAP password updated"
                                           : "S3 SoftAP password rejected", e != ESP_OK);
                update_display_status(&hid, usb, now, true);
            }
        }
        if (uart_link_take_ble(&display_enabled)) {
            esp_err_t e = ble_ctrl_enable(display_enabled);
            if (e == ESP_OK && display_enabled) e = ble_ctrl_advertise(true);
            ESP_LOGI(TAG, "display set BLE %d result=%d", display_enabled, e);
            if (e != ESP_OK) display_notice("Could not change S3 Bluetooth", true);
            update_display_status(&hid, usb, now, true);
        }
        if (uart_link_take_refresh()) update_display_status(&hid, usb, now, true);
        if (uart_link_take_wifi_scan()) {
            /* Queue the scan on the net worker; do not block the FIDO loop. */
            esp_err_t e = net_mgr_request_scan();
            ESP_LOGI(TAG, "display WiFi scan queued=%d", e);
            if (e != ESP_OK) display_notice("Wi-Fi scan failed", true);
            update_display_status(&hid, usb, now, true);
        }
        if (net_mgr_take_scan(s_wifi_aps, 5, &s_wifi_ap_count)) {
            ESP_LOGI(TAG, "display WiFi scan ready count=%d", s_wifi_ap_count);
            if (s_wifi_ap_count <= 0) display_notice("No networks found", true);
            update_display_status(&hid, usb, now, true);
        }
        {
            char nmsg[80];
            bool nerr = false;
            if (net_mgr_take_notice(nmsg, sizeof(nmsg), &nerr)) {
                display_notice(nmsg, nerr);
                update_display_status(&hid, usb, now, true);
            }
        }
        if (uart_link_take_wifi_disconnect()) {
            ESP_LOGI(TAG, "display WiFi disconnect=%d", net_mgr_sta_disconnect());
            update_display_status(&hid, usb, now, true);
        }
        net_sta_cfg_t connect_cfg;
        mbedtls_platform_zeroize(&connect_cfg, sizeof(connect_cfg));
        if (uart_link_take_wifi_connect(&connect_cfg)) {
            esp_err_t e = net_mgr_sta_connect_cfg(&connect_cfg);
            ESP_LOGI(TAG, "display WiFi connect=%d SSID=%s enterprise=%d",
                     e, connect_cfg.ssid, connect_cfg.enterprise);
            mbedtls_platform_zeroize(&connect_cfg, sizeof(connect_cfg));
            if (e != ESP_OK) display_notice("Wi-Fi connect failed", true);
            update_display_status(&hid, usb, now, true);
        }
        char forget_ssid[33];
        memset(forget_ssid, 0, sizeof(forget_ssid));
        if (uart_link_take_wifi_forget(forget_ssid, sizeof(forget_ssid))) {
            esp_err_t e = net_mgr_sta_forget_ssid(forget_ssid);
            ESP_LOGI(TAG, "display WiFi forget=%d", e);
            display_notice(e == ESP_OK ? "Saved Wi-Fi removed" : "Failed to remove saved Wi-Fi",
                           e != ESP_OK);
            memset(forget_ssid, 0, sizeof(forget_ssid));
            update_display_status(&hid, usb, now, true);
        }
        if (uart_link_take_ble_scan()) {
            esp_err_t e = ble_ctrl_scan();
            if (e != ESP_OK)
                display_notice(e == ESP_ERR_INVALID_STATE ? "Turn S3 Bluetooth on first" :
                               "Bluetooth scan failed", true);
            update_display_status(&hid, usb, now, true);
        }
        char ble_addr[18];
        memset(ble_addr, 0, sizeof(ble_addr));
        if (uart_link_take_ble_connect(ble_addr, sizeof(ble_addr))) {
            esp_err_t e = ble_ctrl_connect_addr(ble_addr);
            if (e != ESP_OK)
                display_notice(e == ESP_ERR_NO_MEM ? "All Bluetooth links busy: disconnect one first" : "Bluetooth connect failed", true);
            memset(ble_addr, 0, sizeof(ble_addr));
            update_display_status(&hid, usb, now, true);
        }
        memset(ble_addr, 0, sizeof(ble_addr));
        if (uart_link_take_ble_disconnect(ble_addr, sizeof(ble_addr))) {
            esp_err_t e = ble_ctrl_disconnect_addr(ble_addr);
            if (e != ESP_OK) display_notice("Bluetooth disconnect failed", true);
            memset(ble_addr, 0, sizeof(ble_addr));
            update_display_status(&hid, usb, now, true);
        }
        memset(ble_addr, 0, sizeof(ble_addr));
        if (uart_link_take_ble_forget(ble_addr, sizeof(ble_addr))) {
            esp_err_t e = ble_ctrl_forget(ble_addr);
            display_notice(e == ESP_OK ? "Forgot Bluetooth device" : "Could not forget device", e != ESP_OK);
            memset(ble_addr, 0, sizeof(ble_addr));
            update_display_status(&hid, usb, now, true);
        }
        bool ble_accept = false;
        if (uart_link_take_ble_pair(&ble_accept)) {
            esp_err_t e = ble_ctrl_pair_reply(ble_accept);
            display_notice(e == ESP_OK ? (ble_accept ? "Pairing accepted" : "Pairing rejected") :
                           "No pairing request", e != ESP_OK);
            update_display_status(&hid, usb, now, true);
        }
        uint32_t ble_passkey = 0;
        if (uart_link_take_ble_passkey(&ble_passkey)) {
            esp_err_t e = ble_ctrl_pair_passkey(ble_passkey);
            ble_passkey = 0;
            display_notice(e == ESP_OK ? "Passkey sent" : "Passkey not accepted", e != ESP_OK);
            update_display_status(&hid, usb, now, true);
        }

        char totp_name[48] = {0};
        char totp_secret[89] = {0};
        char totp_issuer[40] = {0};
        char totp_account[48] = {0};
        uint8_t totp_kind = 0, totp_digits = 6;
        uint16_t totp_period = 30;
        uint64_t totp_counter = 0;
        if (uart_link_take_totp_add(totp_name, sizeof(totp_name), totp_secret, sizeof(totp_secret),
                                    &totp_kind, &totp_digits, &totp_period, &totp_counter,
                                    totp_issuer, sizeof(totp_issuer),
                                    totp_account, sizeof(totp_account))) {
            esp_err_t e = ESP_ERR_INVALID_ARG;
            if (totp_digits != 6) {
                display_notice("Only 6-digit codes are supported", true);
            } else if (totp_kind == 0 && totp_period != 30) {
                display_notice("TOTP period must be 30 seconds", true);
            } else {
                e = totp_store_add_ex(totp_name, totp_secret, totp_issuer, totp_account,
                                      totp_kind ? OTP_KIND_HOTP : OTP_KIND_TOTP,
                                      totp_digits, totp_period, totp_counter);
                const char *okm = totp_kind ? "HOTP account added" : "TOTP account added";
                display_notice(e == ESP_OK ? okm :
                               (e == ESP_ERR_NO_MEM ? "OTP store is full" : "Invalid secret or name"),
                               e != ESP_OK);
            }
            mbedtls_platform_zeroize(totp_secret, sizeof(totp_secret));
            ESP_LOGI(TAG, "display TOTP add result=%d", e);
            update_display_status(&hid, usb, now, true);
        }
        int totp_type = -1;
        if (uart_link_take_otp_type(&totp_type)) {
            (void)otp_kbd_request(totp_type);   /* sends its own result notice */
            update_display_status(&hid, usb, now, true);
        }
        bool type_enter_on = true;
        if (uart_link_take_type_enter(&type_enter_on)) {
            (void)otp_kbd_set_enter(type_enter_on);
            display_notice(type_enter_on ? "Type Enter: on" : "Type Enter: off", false);
            update_display_status(&hid, usb, now, true);
        }
        int totp_del = -1;
        if (uart_link_take_totp_del(&totp_del)) {
            esp_err_t e = totp_store_del(totp_del);
            display_notice(e == ESP_OK ? "Account deleted" : "Could not delete account", e != ESP_OK);
            ESP_LOGI(TAG, "display TOTP delete index=%d result=%d", totp_del, e);
            update_display_status(&hid, usb, now, true);
        }
        /* Display PIN change runs PBKDF2 several times: do it in a worker task so
         * this loop keeps sending CTAPHID keepalives. Results are collected below. */
        char pin_new[73] = {0};
        {
            char pin_old[73] = {0};
            if (uart_link_take_pin_change(pin_old, sizeof(pin_old), pin_new, sizeof(pin_new))) {
                if (!pin_worker_submit(PIN_JOB_CHANGE, pin_old, pin_new))
                    display_notice("PIN change busy", true);
                mbedtls_platform_zeroize(pin_old, sizeof(pin_old));
                mbedtls_platform_zeroize(pin_new, sizeof(pin_new));
            }
            /* Boot unlock: PIN typed on the display lock screen. */
            if (uart_link_take_unlock(pin_old, sizeof(pin_old))) {
                if (!pin_worker_submit(PIN_JOB_UNLOCK, NULL, pin_old))
                    display_notice("Busy, try again", true);
                mbedtls_platform_zeroize(pin_old, sizeof(pin_old));
            }
            if (uart_link_take_lock()) {
                if (!pin_worker_submit(PIN_JOB_LOCK, NULL, NULL))
                    display_notice("Busy, try again", true);
            }
            pin_res_t r;
            if (pin_worker_take_result(&r)) {
                const esp_err_t e = r.err;
                if (r.kind == PIN_JOB_UNLOCK) {
                    char msg[48];
                    if (e == ESP_OK) snprintf(msg, sizeof(msg), "Key unlocked");
                    else if (e == ESP_ERR_INVALID_RESPONSE)
                        snprintf(msg, sizeof(msg), "Wrong PIN - %u tries left", (unsigned)fp_lab_pin_retries());
                    else if (e == ESP_ERR_NOT_FINISHED)
                        snprintf(msg, sizeof(msg), "3 wrong PINs: power-cycle the key");
                    else if (e == ESP_ERR_NOT_ALLOWED) snprintf(msg, sizeof(msg), "PIN blocked");
                    else if (e == ESP_ERR_INVALID_ARG) snprintf(msg, sizeof(msg), "PIN must be 12-63 characters");
                    else snprintf(msg, sizeof(msg), "Unlock failed");
                    display_notice(msg, e != ESP_OK);
                    ESP_LOGI(TAG, "display unlock result=%d", e);   /* result code only */
                } else if (r.kind == PIN_JOB_LOCK) {
                    display_notice("Key locked", false);
                    ESP_LOGI(TAG, "display lock");
                } else {
                    if (e == ESP_OK) fp_lab_custom_set(true);
                    pin_custom_refresh();
                    display_notice(e == ESP_OK ? "FIDO PIN changed" : "PIN change failed", e != ESP_OK);
                    ESP_LOGI(TAG, "display PIN change result=%d", e);
                }
                update_display_status(&hid, usb, now, true);
            }
        }
        if (uart_link_take_pin_set(pin_new, sizeof(pin_new))) {
            esp_err_t e;
            pin_custom_refresh();
            if (s_pin_custom) {
                e = ESP_ERR_INVALID_STATE;   /* never bypass the current-PIN check */
                display_notice("A PIN is already set; use Change PIN", true);
            } else {
                e = set_pin_from_lab_default(pin_new);
                if (e == ESP_OK) fp_lab_custom_set(true);
                display_notice(e == ESP_OK ? "FIDO PIN set" : "PIN set failed", e != ESP_OK);
            }
            mbedtls_platform_zeroize(pin_new, sizeof(pin_new));
            pin_custom_refresh();
            ESP_LOGI(TAG, "display PIN set result=%d", e);
            update_display_status(&hid, usb, now, true);
        }
        {
            /* Cheap NVS read; picks up CTAP setPIN/changePIN from a browser. */
            static uint32_t last_pin_check;
            if ((uint32_t)(now - last_pin_check) >= 15000u) {   /* SUR-61: was 2 s; CTAP path refreshes on its own */
                last_pin_check = now;
                if (fp_lab_custom_get() >= 0) {
                    bool before = s_pin_custom;
                    pin_custom_refresh();
                    if (before != s_pin_custom) update_display_status(&hid, usb, now, true);
                }
            }
        }

        bool pressed=(gpio_get_level(PIN_USER_PRESENCE)==UP_PRESSED_LEVEL);
        if (pressed && !was_pressed) {
            press_start_ms=now;
            long_fired=false;
        }
        if (pressed && was_pressed && !long_fired &&
            (uint32_t)(now-press_start_ms)>=LONG_PRESS_MS) {
            long_fired=true;
            if (!any_waiting(&hid)) {
                if (s_otp_mode) {
                    s_otp_mode = false;
                    ESP_LOGI(TAG, "TOTP exit");
                } else {
                    s_otp_mode = true;
                    s_otp_index = otp_first_index();
                    ESP_LOGI(TAG, "TOTP enter index=%d", s_otp_index);
                }
            }
        }
        if (!pressed && was_pressed) {
            uint32_t dur=(uint32_t)(now-press_start_ms);
            if (!long_fired && dur>75u && dur<LONG_PRESS_MS) {
                if (s_otp_mode) {
                    if (dur >= MEDIUM_PRESS_MS) {
                        /* ~0.6s: type current TOTP/HOTP + Enter via USB keyboard */
                        otp_autosubmit();
                    } else {
                        otp_next_account();
                    }
                } else {
                    ESP_LOGI(TAG,"Touch UP on GPIO%d", (int)PIN_USER_PRESENCE);
                    if (hid.waiting_for_touch) ctaphid_touch(&hid,now);
                    else if (ble_hid_ctaphid() && ble_hid_ctaphid()->waiting_for_touch) ctaphid_touch(ble_hid_ctaphid(),now);
                    else if (ctapble_waiting_for_touch()) ctapble_touch_for_nonce(0, now);
                    else ctaphid_touch(&hid,now);
                }
            }
        }
        was_pressed=pressed;

        static bool was_pending = false;
        const bool any_pending = any_waiting(&hid);
        if (any_pending != was_pending) {
            was_pending = any_pending;
            update_display_status(&hid, usb, now, true);
        }
    }
}
