#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "cJSON.h"
#include "display_command.h"

int main(void) {
    display_command_t cmd;
    assert(display_command_parse("{\"cmd\":\"wifi\",\"enable\":true}", &cmd));
    assert(cmd.type == DISPLAY_CMD_WIFI && cmd.enabled);
    assert(!display_command_parse("{\"cmd\":\"wifi\"}", &cmd));
    assert(!display_command_parse("{\"cmd\":\"wifi\",\"enable\":\"true\"}", &cmd));

    assert(display_command_parse("{\"cmd\":\"approve\",\"nonce\":4294967295}", &cmd));
    assert(cmd.type == DISPLAY_CMD_APPROVE && cmd.nonce == UINT32_MAX);
    assert(!display_command_parse("{\"cmd\":\"approve\",\"nonce\":0}", &cmd));
    assert(!display_command_parse("{\"cmd\":\"approve\",\"nonce\":1.5}", &cmd));
    assert(!display_command_parse("{\"cmd\":\"approve\",\"nonce\":4294967296}", &cmd));

    assert(display_command_parse(
        "{\"cmd\":\"wifi_connect\",\"ssid\":\"a{\\\"b}\",\"password\":\"a\\\\b\"}", &cmd));
    assert(cmd.type == DISPLAY_CMD_WIFI_CONNECT);
    assert(strcmp(cmd.ssid, "a{\"b}") == 0 && strcmp(cmd.password, "a\\b") == 0);
    assert(!display_command_parse(
        "{\"cmd\":\"wifi_connect\",\"ssid\":\"012345678901234567890123456789012\",\"password\":\"\"}",
        &cmd));
    assert(!display_command_parse("{\"cmd\":\"refresh\"} garbage", &cmd));

    char quoted[128];
    const char *name = "a\"b\\c\n";
    assert(display_json_quote(name, quoted, sizeof(quoted)));
    cJSON *value = cJSON_Parse(quoted);
    assert(cJSON_IsString(value) && strcmp(value->valuestring, name) == 0);
    cJSON_Delete(value);
    assert(!display_json_quote(name, quoted, 4));
    assert(display_command_parse("{\"cmd\":\"ble\",\"enable\":false}", &cmd));
    assert(cmd.type == DISPLAY_CMD_BLE && !cmd.enabled);
    assert(display_command_parse(
        "{\"cmd\":\"totp_add\",\"name\":\"Work\",\"secret\":\"MFRGGZDFMZTWQ2LK\",\"kind\":\"totp\",\"digits\":6,\"period\":30}",
        &cmd));
    assert(cmd.type == DISPLAY_CMD_TOTP_ADD && cmd.kind == 0 && cmd.digits == 6 && cmd.period == 30);
    assert(strcmp(cmd.name, "Work") == 0);
    memset(cmd.secret, 0, sizeof(cmd.secret));
    assert(display_command_parse("{\"cmd\":\"totp_del\",\"index\":2}", &cmd));
    assert(cmd.type == DISPLAY_CMD_TOTP_DEL && cmd.index == 2);
    assert(!display_command_parse("{\"cmd\":\"pin_change\",\"old\":\"short\",\"new\":\"also-short\"}", &cmd));
    assert(!display_command_parse("{\"cmd\":\"pin_set\",\"new\":\"short\"}", &cmd));
    assert(display_command_parse("{\"cmd\":\"pin_set\",\"new\":\"abcdefghijkl\"}", &cmd));
    assert(cmd.type == DISPLAY_CMD_PIN_SET && strlen(cmd.pin_new) == 12);
    memset(cmd.pin_new, 0, sizeof(cmd.pin_new));
    assert(display_command_parse("{\"cmd\":\"ready\"}", &cmd));
    assert(cmd.type == DISPLAY_CMD_READY);
    assert(!display_command_parse("{\"cmd\":\"ready_please\"}", &cmd));
    assert(display_command_parse("{\"cmd\":\"ap_pass\",\"password\":\"testpass1\"}", &cmd));
    assert(cmd.type == DISPLAY_CMD_AP_PASS && strlen(cmd.password) == 9);
    memset(cmd.password, 0, sizeof(cmd.password));
    assert(!display_command_parse("{\"cmd\":\"ap_pass\",\"password\":\"short\"}", &cmd));
    assert(!display_command_parse("{\"cmd\":\"ap_pass\"}", &cmd));

    puts("PASS: UART display commands and escaped SSIDs");

}
