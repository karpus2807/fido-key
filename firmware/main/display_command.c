#include "display_command.h"

#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "cJSON.h"
#include "net_mgr.h"
#include "totp.h"

static void clear_secret(char *text) {
    if (!text) return;
    volatile char *p = text;
    while (*p) *p++ = '\0';
}

static void wipe(char *text, size_t n) {
    if (!text) return;
    volatile char *p = text;
    for (size_t i = 0; i < n; ++i) p[i] = '\0';
}

bool display_command_parse(const char *json, display_command_t *out) {
    if (!json || !out) return false;
    memset(out, 0, sizeof(*out));
    cJSON *root = cJSON_ParseWithOpts(json, NULL, 1);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return false;
    }

    const cJSON *name = cJSON_GetObjectItemCaseSensitive(root, "cmd");
    const cJSON *enable = cJSON_GetObjectItemCaseSensitive(root, "enable");
    const cJSON *nonce = cJSON_GetObjectItemCaseSensitive(root, "nonce");
    const cJSON *ssid = cJSON_GetObjectItemCaseSensitive(root, "ssid");
    cJSON *password = cJSON_GetObjectItemCaseSensitive(root, "password");
    const cJSON *acct = cJSON_GetObjectItemCaseSensitive(root, "name");
    const cJSON *issuer = cJSON_GetObjectItemCaseSensitive(root, "issuer");
    const cJSON *account = cJSON_GetObjectItemCaseSensitive(root, "account");
    cJSON *secret = cJSON_GetObjectItemCaseSensitive(root, "secret");
    const cJSON *kind = cJSON_GetObjectItemCaseSensitive(root, "kind");
    const cJSON *digits = cJSON_GetObjectItemCaseSensitive(root, "digits");
    const cJSON *period = cJSON_GetObjectItemCaseSensitive(root, "period");
    const cJSON *index = cJSON_GetObjectItemCaseSensitive(root, "index");
    const cJSON *counter = cJSON_GetObjectItemCaseSensitive(root, "counter");
    cJSON *pin_old = cJSON_GetObjectItemCaseSensitive(root, "old");
    cJSON *pin_new = cJSON_GetObjectItemCaseSensitive(root, "new");
    cJSON *pin_unlock = cJSON_GetObjectItemCaseSensitive(root, "pin");
    bool valid = cJSON_IsString(name) && name->valuestring;
    if (valid && strcmp(name->valuestring, "wifi") == 0) {
        out->type = DISPLAY_CMD_WIFI;
        valid = cJSON_IsBool(enable);
        out->enabled = cJSON_IsTrue(enable);
    } else if (valid && strcmp(name->valuestring, "sta_enable") == 0) {
        out->type = DISPLAY_CMD_STA_ENABLE;
        valid = cJSON_IsBool(enable);
        out->enabled = cJSON_IsTrue(enable);
    } else if (valid && strcmp(name->valuestring, "ble") == 0) {
        out->type = DISPLAY_CMD_BLE;
        valid = cJSON_IsBool(enable);
        out->enabled = cJSON_IsTrue(enable);
    } else if (valid && strcmp(name->valuestring, "refresh") == 0) {
        out->type = DISPLAY_CMD_REFRESH;
    } else if (valid && strcmp(name->valuestring, "wifi_scan") == 0) {
        out->type = DISPLAY_CMD_WIFI_SCAN;
    } else if (valid && strcmp(name->valuestring, "wifi_disconnect") == 0) {
        out->type = DISPLAY_CMD_WIFI_DISCONNECT;
    } else if (valid && strcmp(name->valuestring, "wifi_connect") == 0) {
        out->type = DISPLAY_CMD_WIFI_CONNECT;
        out->authmode = NET_AUTH_AUTO;
        const cJSON *identity = cJSON_GetObjectItemCaseSensitive(root, "identity");
        const cJSON *username = cJSON_GetObjectItemCaseSensitive(root, "username");
        const cJSON *anonymous = cJSON_GetObjectItemCaseSensitive(root, "anonymous");
        const cJSON *eap = cJSON_GetObjectItemCaseSensitive(root, "eap");
        const cJSON *phase2 = cJSON_GetObjectItemCaseSensitive(root, "phase2");
        const cJSON *auth = cJSON_GetObjectItemCaseSensitive(root, "auth");
        const cJSON *hidden = cJSON_GetObjectItemCaseSensitive(root, "hidden");
        const cJSON *enterprise = cJSON_GetObjectItemCaseSensitive(root, "enterprise");
        const cJSON *validate = cJSON_GetObjectItemCaseSensitive(root, "validate");
        const bool has_pass = cJSON_IsString(password) && password->valuestring;
        valid = cJSON_IsString(ssid) && ssid->valuestring &&
                strlen(ssid->valuestring) > 0 &&
                strlen(ssid->valuestring) < sizeof(out->ssid) &&
                (!has_pass || strlen(password->valuestring) < sizeof(out->password));
        if (valid && identity && cJSON_IsString(identity) && identity->valuestring &&
            strlen(identity->valuestring) >= sizeof(out->identity)) valid = false;
        if (valid && username && cJSON_IsString(username) && username->valuestring &&
            strlen(username->valuestring) >= sizeof(out->username)) valid = false;
        if (valid && anonymous && cJSON_IsString(anonymous) && anonymous->valuestring &&
            strlen(anonymous->valuestring) >= sizeof(out->anonymous)) valid = false;
        if (valid) {
            strcpy(out->ssid, ssid->valuestring);
            if (has_pass) strcpy(out->password, password->valuestring);
            if (identity && cJSON_IsString(identity) && identity->valuestring)
                strcpy(out->identity, identity->valuestring);
            if (username && cJSON_IsString(username) && username->valuestring)
                strcpy(out->username, username->valuestring);
            if (anonymous && cJSON_IsString(anonymous) && anonymous->valuestring)
                strcpy(out->anonymous, anonymous->valuestring);
            out->enterprise = cJSON_IsTrue(enterprise) ? 1 : 0;
            out->hidden = cJSON_IsTrue(hidden) ? 1 : 0;
            out->validate_ca = cJSON_IsTrue(validate) ? 1 : 0;
            if (cJSON_IsNumber(auth) && auth->valuedouble >= 0 && auth->valuedouble <= 255 &&
                (double)(uint8_t)auth->valuedouble == auth->valuedouble)
                out->authmode = (uint8_t)auth->valuedouble;
            /* Explicit values; a missing or unknown value keeps the PEAP/MSCHAPv2 default. */
            if (cJSON_IsString(eap) && eap->valuestring) {
                if (strcasecmp(eap->valuestring, "ttls") == 0) out->eap = NET_EAP_TTLS;
                else if (strcasecmp(eap->valuestring, "peap") == 0) out->eap = NET_EAP_PEAP;
            }
            if (cJSON_IsString(phase2) && phase2->valuestring) {
                if (strcasecmp(phase2->valuestring, "pap") == 0) out->phase2 = NET_PHASE2_PAP;
                else if (strcasecmp(phase2->valuestring, "mschapv2") == 0) out->phase2 = NET_PHASE2_MSCHAPV2;
            }
        }
    } else if (valid && strcmp(name->valuestring, "wifi_forget") == 0) {
        out->type = DISPLAY_CMD_WIFI_FORGET;
        valid = cJSON_IsString(ssid) && ssid->valuestring &&
                strlen(ssid->valuestring) > 0 &&
                strlen(ssid->valuestring) < sizeof(out->ssid);
        if (valid) strcpy(out->ssid, ssid->valuestring);
    } else if (valid && strcmp(name->valuestring, "totp_add") == 0) {
        out->type = DISPLAY_CMD_TOTP_ADD;
        valid = cJSON_IsString(acct) && acct->valuestring &&
                cJSON_IsString(secret) && secret->valuestring &&
                strlen(acct->valuestring) > 0 &&
                strlen(acct->valuestring) < sizeof(out->name) &&
                strlen(secret->valuestring) > 0 &&
                strlen(secret->valuestring) < sizeof(out->secret);
        if (valid) {
            strcpy(out->name, acct->valuestring);
            if (cJSON_IsString(issuer) && issuer->valuestring &&
                strlen(issuer->valuestring) < sizeof(out->issuer))
                strcpy(out->issuer, issuer->valuestring);
            if (cJSON_IsString(account) && account->valuestring &&
                strlen(account->valuestring) < sizeof(out->account))
                strcpy(out->account, account->valuestring);
            strcpy(out->secret, secret->valuestring);
            out->digits = 6;
            if (cJSON_IsNumber(digits) && digits->valuedouble >= 4 && digits->valuedouble <= 10 &&
                (double)(uint8_t)digits->valuedouble == digits->valuedouble)
                out->digits = (uint8_t)digits->valuedouble;
            out->period = 30;
            if (cJSON_IsNumber(period) && period->valuedouble >= 1 && period->valuedouble <= 300 &&
                (double)(uint16_t)period->valuedouble == period->valuedouble)
                out->period = (uint16_t)period->valuedouble;
            out->counter = 0;
            if (cJSON_IsNumber(counter) && counter->valuedouble >= 0 &&
                counter->valuedouble < 9007199254740992.0 /* 2^53: exact integer range of double */)
                out->counter = (uint64_t)counter->valuedouble;
            out->kind = 0;
            if (cJSON_IsString(kind) && kind->valuestring &&
                (strcmp(kind->valuestring, "hotp") == 0 ||
                 strcmp(kind->valuestring, "HOTP") == 0)) {
                out->kind = 1;
            }
        }
    } else if (valid && strcmp(name->valuestring, "totp_del") == 0) {
        out->type = DISPLAY_CMD_TOTP_DEL;
        valid = cJSON_IsNumber(index) && index->valuedouble >= 0 &&
                index->valuedouble <= (double)(TOTP_MAX_ACCOUNTS - 1) &&
                (double)(int)index->valuedouble == index->valuedouble;
        if (valid) out->index = (int)index->valuedouble;
    } else if (valid && strcmp(name->valuestring, "otp_type") == 0) {
        out->type = DISPLAY_CMD_OTP_TYPE;
        valid = cJSON_IsNumber(index) && index->valuedouble >= 0 &&
                index->valuedouble <= (double)(TOTP_MAX_ACCOUNTS - 1) &&
                (double)(int)index->valuedouble == index->valuedouble;
        if (valid) out->index = (int)index->valuedouble;
    } else if (valid && strcmp(name->valuestring, "type_enter") == 0) {
        out->type = DISPLAY_CMD_TYPE_ENTER;
        valid = cJSON_IsBool(enable);
        out->enabled = cJSON_IsTrue(enable);
    } else if (valid && strcmp(name->valuestring, "pin_change") == 0) {
        out->type = DISPLAY_CMD_PIN_CHANGE;
        valid = cJSON_IsString(pin_old) && pin_old->valuestring &&
                cJSON_IsString(pin_new) && pin_new->valuestring &&
                strlen(pin_old->valuestring) >= 12 &&
                strlen(pin_new->valuestring) >= 12 &&
                strlen(pin_old->valuestring) < sizeof(out->pin_old) &&
                strlen(pin_new->valuestring) < sizeof(out->pin_new);
        if (valid) {
            strcpy(out->pin_old, pin_old->valuestring);
            strcpy(out->pin_new, pin_new->valuestring);
        }
    } else if (valid && strcmp(name->valuestring, "unlock") == 0) {
        out->type = DISPLAY_CMD_UNLOCK;
        valid = cJSON_IsString(pin_unlock) && pin_unlock->valuestring &&
                strlen(pin_unlock->valuestring) >= 1 &&
                strlen(pin_unlock->valuestring) < sizeof(out->pin_new);
        if (valid) strcpy(out->pin_new, pin_unlock->valuestring);
    } else if (valid && strcmp(name->valuestring, "lock") == 0) {
        out->type = DISPLAY_CMD_LOCK;
    } else if (valid && strcmp(name->valuestring, "pin_set") == 0) {
        out->type = DISPLAY_CMD_PIN_SET;
        valid = cJSON_IsString(pin_new) && pin_new->valuestring &&
                strlen(pin_new->valuestring) >= 12 &&
                strlen(pin_new->valuestring) < sizeof(out->pin_new);
        if (valid) strcpy(out->pin_new, pin_new->valuestring);
    } else if (valid && strcmp(name->valuestring, "ap_pass") == 0) {
        out->type = DISPLAY_CMD_AP_PASS;
        valid = cJSON_IsString(password) && password->valuestring &&
                strlen(password->valuestring) >= 8 &&
                strlen(password->valuestring) < sizeof(out->password);
        if (valid) strcpy(out->password, password->valuestring);
    } else if (valid && strcmp(name->valuestring, "ble_scan") == 0) {
        out->type = DISPLAY_CMD_BLE_SCAN;
    } else if (valid && strcmp(name->valuestring, "ble_connect") == 0) {
        out->type = DISPLAY_CMD_BLE_CONNECT;
        const cJSON *addr = cJSON_GetObjectItemCaseSensitive(root, "addr");
        valid = cJSON_IsString(addr) && addr->valuestring &&
                strlen(addr->valuestring) >= 11 &&
                strlen(addr->valuestring) < sizeof(out->addr);
        if (valid) strcpy(out->addr, addr->valuestring);
    } else if (valid && strcmp(name->valuestring, "ble_disconnect") == 0) {
        out->type = DISPLAY_CMD_BLE_DISCONNECT;
        const cJSON *addr = cJSON_GetObjectItemCaseSensitive(root, "addr");
        valid = cJSON_IsString(addr) && addr->valuestring && addr->valuestring[0] &&
                strlen(addr->valuestring) < sizeof(out->addr);
        if (valid) strcpy(out->addr, addr->valuestring);
    } else if (valid && strcmp(name->valuestring, "ble_forget") == 0) {
        out->type = DISPLAY_CMD_BLE_FORGET;
        const cJSON *addr = cJSON_GetObjectItemCaseSensitive(root, "addr");
        valid = cJSON_IsString(addr) && addr->valuestring &&
                strlen(addr->valuestring) >= 11 &&
                strlen(addr->valuestring) < sizeof(out->addr);
        if (valid) strcpy(out->addr, addr->valuestring);
    } else if (valid && strcmp(name->valuestring, "ble_pair") == 0) {
        out->type = DISPLAY_CMD_BLE_PAIR;
        valid = cJSON_IsBool(enable);
        out->enabled = cJSON_IsTrue(enable);
    } else if (valid && strcmp(name->valuestring, "ble_passkey") == 0) {
        out->type = DISPLAY_CMD_BLE_PASSKEY;
        const cJSON *passkey = cJSON_GetObjectItemCaseSensitive(root, "passkey");
        valid = cJSON_IsNumber(passkey) && passkey->valuedouble >= 0 &&
                passkey->valuedouble <= 999999 &&
                (double)(uint32_t)passkey->valuedouble == passkey->valuedouble;
        if (valid) out->passkey = (uint32_t)passkey->valuedouble;
    } else if (valid && strcmp(name->valuestring, "ready") == 0) {
        out->type = DISPLAY_CMD_READY;
    } else if (valid && (strcmp(name->valuestring, "approve") == 0 ||
                         strcmp(name->valuestring, "reject") == 0)) {
        out->type = strcmp(name->valuestring, "approve") == 0
                        ? DISPLAY_CMD_APPROVE : DISPLAY_CMD_REJECT;
        valid = cJSON_IsNumber(nonce) && nonce->valuedouble >= 1.0 &&
                nonce->valuedouble <= UINT32_MAX &&
                (double)(uint32_t)nonce->valuedouble == nonce->valuedouble;
        if (valid) out->nonce = (uint32_t)nonce->valuedouble;
    } else {
        valid = false;
    }

    if (cJSON_IsString(password)) clear_secret(password->valuestring);
    if (cJSON_IsString(secret)) clear_secret(secret->valuestring);
    if (cJSON_IsString(pin_old)) clear_secret(pin_old->valuestring);
    if (cJSON_IsString(pin_new)) clear_secret(pin_new->valuestring);
    if (cJSON_IsString(pin_unlock)) clear_secret(pin_unlock->valuestring);
    cJSON_Delete(root);
    if (!valid) {
        wipe(out->password, sizeof(out->password));
        wipe(out->identity, sizeof(out->identity));
        wipe(out->username, sizeof(out->username));
        wipe(out->anonymous, sizeof(out->anonymous));
        wipe(out->secret, sizeof(out->secret));
        wipe(out->pin_old, sizeof(out->pin_old));
        wipe(out->pin_new, sizeof(out->pin_new));
        memset(out, 0, sizeof(*out));
    }
    return valid;
}

bool display_json_quote(const char *text, char *out, size_t out_size) {
    if (!text || !out || out_size == 0 || out_size > INT32_MAX) return false;
    cJSON *value = cJSON_CreateString(text);
    if (!value) return false;
    const bool success = cJSON_PrintPreallocated(value, out, (int)out_size, 0);
    cJSON_Delete(value);
    return success;
}
