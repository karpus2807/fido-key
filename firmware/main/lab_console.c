#include "lab_console.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "battery.h"
#include "ds3231.h"
#include "fido_crypto.h"
#include "i2c_bus.h"
#include "totp.h"

static const char *TAG = "lab_console";
#define UART_NUM UART_NUM_0
#define RD_BUF 256

static void help(void) {
    printf("\nFidokey LAB console (UART0)\n");
    printf("  help\n");
    printf("  time / time set <unix>   (also saves DS3231 CMOS)\n");
    printf("  rtc                      read CMOS unix\n");
    printf("  i2cscan                  read-only scan of I2C0 (21/47) and I2C1 (8/9), wakes ATECC608B 0x60 first\n");
    printf("  totp list | totp add <name> <BASE32>\n");
    printf("  lbl | lbl set <i> <issuer> <account>\n");
    printf("  totp del <i> | totp clear | totp code [i]\n");
    printf("  hotp add <name> <BASE32> [counter]\n");
    printf("  hotp next <i>            advance HOTP counter\n");
    printf("Touch OTP mode: short=next acct, ~0.6s=HOTP next code, hold=exit\n\n");
}

static void handle_line(char *line) {
    while (*line == ' ' || *line == '\t') line++;
    char *nl = strpbrk(line, "\r\n");
    if (nl) *nl = 0;
    if (!line[0]) return;

    if (!strcmp(line, "help") || !strcmp(line, "?")) { help(); return; }
    if (!strcmp(line, "time")) {
        printf("unix=%lld set=%d rtc=%s\n", (long long)totp_time_unix(),
               (int)totp_time_is_set(), ds3231_ready() ? "yes" : "no");
        return;
    }
    if (!strcmp(line, "i2cscan")) {
        int n0 = i2c_bus_scan(i2c_bus0_get(), "I2C0 SDA21/SCL47");
        int n1 = i2c_bus_scan(i2c_bus1_get(), "I2C1 SDA8/SCL9");
        printf("I2C0: %d device(s), I2C1: %d device(s)\n", n0, n1);
        return;
    }
    if (!strcmp(line, "rtc")) {
        printf("status=%s\n", ds3231_cell_status());
        if (!ds3231_ready()) return;
        int64_t u = 0;
        esp_err_t e = ds3231_get_unix(&u);
        if (e != ESP_OK) printf("CMOS: Replace cell / time lost (OSF) — SNTP or time set\n");
        else printf("cmos_unix=%lld  CMOS OK\n", (long long)u);
        return;
    }
    if (!strncmp(line, "time set ", 9)) {
        if (!fc_is_unlocked()) { printf("locked: unlock the key first\n"); return; }
        esp_err_t e = totp_time_set_unix(atoll(line + 9));
        printf("%s\n", e == ESP_OK ? "OK (ESP+CMOS)" : "FAIL");
        return;
    }
    if (!strcmp(line, "lbl") || !strcmp(line, "lbl dump")) {
        totp_store_log_labels();
        printf("label lengths logged (no secrets)\n");
        return;
    }
    if (!strncmp(line, "lbl set ", 8)) {
        char *rest = line + 8;
        while (*rest == ' ') rest++;
        int idx = atoi(rest);
        char *sp = strchr(rest, ' ');
        if (!sp) { printf("usage: lbl set <i> <issuer> <account>\n"); return; }
        while (*sp == ' ') sp++;
        char *issuer = sp;
        char *acc = strrchr(issuer, ' ');
        if (!acc || acc == issuer) { printf("usage: lbl set <i> <issuer> <account>\n"); return; }
        *acc++ = 0;
        while (*acc == ' ') acc++;
        esp_err_t e = totp_store_set_label(idx, issuer, acc);
        printf("%s\n", e == ESP_OK ? "OK" : "FAIL");
        if (e == ESP_OK) totp_store_log_labels();
        return;
    }
    if (!strcmp(line, "totp list") || !strcmp(line, "otp list")) {
        int n = 0;
        for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
            totp_account_t a;
            if (!totp_store_get(i, &a)) continue;
            if (a.kind == OTP_KIND_HOTP)
                printf("[%d] HOTP %s c=%llu\n", i, a.name, (unsigned long long)a.counter);
            else
                printf("[%d] TOTP %s\n", i, a.name);
            n++;
        }
        if (!n) printf("(empty)\n");
        return;
    }
    if (!strncmp(line, "totp add ", 9)) {
        char *rest = line + 9;
        char *sp = strchr(rest, ' ');
        if (!sp) { printf("usage: totp add <name> <BASE32>\n"); return; }
        *sp = 0;
        const char *b32 = sp + 1;
        while (*b32 == ' ') b32++;
        printf("%s\n", totp_store_add(rest, b32) == ESP_OK ? "OK" : "FAIL");
        return;
    }
    if (!strncmp(line, "hotp add ", 9)) {
        char *rest = line + 9;
        char *sp = strchr(rest, ' ');
        if (!sp) { printf("usage: hotp add <name> <BASE32> [counter]\n"); return; }
        *sp = 0;
        char *b32 = sp + 1;
        while (*b32 == ' ') b32++;
        uint64_t ctr = 0;
        char *sp2 = strchr(b32, ' ');
        if (sp2) {
            *sp2 = 0;
            ctr = (uint64_t)atoll(sp2 + 1);
        }
        printf("%s\n", hotp_store_add(rest, b32, ctr) == ESP_OK ? "OK" : "FAIL");
        return;
    }
    if (!strncmp(line, "hotp next ", 10)) {
        int idx = atoi(line + 10);
        int code = hotp_advance(idx);
        if (code < 0) printf("FAIL\n");
        else printf("OK %06d\n", code);
        return;
    }
    if (!strncmp(line, "totp del ", 9)) {
        printf("%s\n", totp_store_del(atoi(line + 9)) == ESP_OK ? "OK" : "FAIL");
        return;
    }
    if (!strcmp(line, "totp clear")) {
        if (!fc_is_unlocked()) { printf("locked: unlock the key first\n"); return; }
        printf("%s\n", totp_store_clear() == ESP_OK ? "OK" : "FAIL");
        return;
    }
    if (!strncmp(line, "totp code", 9)) {
        if (!fc_is_unlocked()) { printf("locked: unlock the key first\n"); return; }
        int64_t now = totp_time_unix();
        int only = (line[9] == ' ') ? atoi(line + 10) : -1;
        for (int i = 0; i < TOTP_MAX_ACCOUNTS; i++) {
            if (only >= 0 && i != only) continue;
            totp_account_t a;
            if (!totp_store_get(i, &a)) continue;
            if (a.kind == OTP_KIND_HOTP) {
                printf("[%d] HOTP %s  %06d  c=%llu\n", i, a.name, hotp_code(&a),
                       (unsigned long long)a.counter);
            } else {
                if (!totp_time_is_set()) {
                    printf("set time first for TOTP\n");
                    return;
                }
                printf("[%d] TOTP %s  %06d  (%ds)\n", i, a.name, totp_code_now(&a, now),
                       totp_seconds_left(now));
            }
        }
        return;
    }
    printf("unknown: %s  (help)\n", line);
}

static void console_task(void *arg) {
    (void)arg;
    uart_config_t uc = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    if (!uart_is_driver_installed(UART_NUM)) {
        uart_driver_install(UART_NUM, 1024, 0, 0, NULL, 0);
        uart_param_config(UART_NUM, &uc);
    }
    help();
    char line[RD_BUF];
    size_t pos = 0;
    while (true) {
        uint8_t ch;
        int n = uart_read_bytes(UART_NUM, &ch, 1, pdMS_TO_TICKS(100));
        if (n <= 0) continue;
        if (ch == '\r') continue;
        if (ch == '\n') {
            line[pos] = 0;
            handle_line(line);
            pos = 0;
            printf("> ");
            fflush(stdout);
            continue;
        }
        if (ch == 0x08 || ch == 0x7F) {
            if (pos) pos--;
            continue;
        }
        if (pos + 1 < sizeof(line)) line[pos++] = (char)ch;
    }
}

void lab_console_start(void) {
    xTaskCreate(console_task, "lab_console", 4096, NULL, 3, NULL);
    ESP_LOGI(TAG, "LAB console on UART0 @115200");
}
