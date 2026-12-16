/*
 * One-shot ATECC608B provisioning (SUR-57). Reached ONLY from the web action
 * POST /api/chip/provision (HTTPS, admin session, FIDO PIN unlocked, typed confirmation).
 * Nothing here runs at boot.
 *
 * Order (each step is skipped when the chip already shows it done, so a power cut at any
 * point can be resumed by running the action again):
 *   0  web secret must decrypt this firmware's defaults blob (software model of the MAC),
 *      otherwise abort before touching the chip.
 *   1  read config, compare bytes 16..127 with the factory layout read from this chip on
 *      2026-12-15. Abort on any difference. (No config write: the factory layout is used.)
 *   2  LOCK CONFIG with the CRC of exactly the bytes just compared.          IRREVERSIBLE
 *   3  Random must now be real (not the ff ff test pattern).
 *   4  write slot 4 (chip random, discarded), slot 3 (web secret), slot 5 (chip random =
 *      device key). Pre-lock MAC check where the chip allows it.
 *   5  LOCK DATA, then GenKey slot 0.                                        IRREVERSIBLE
 *   6  verify: MAC(slot 3) == software MAC(web secret), MAC(slot 5) == software MAC(device
 *      key) (or deterministic if resumed), sign/verify with slot 0, counter readable.
 *   7  store fk_chip/prov=1 and the slot-0 public key in NVS. Migrations then run on the
 *      next boot (TOTP, Wi-Fi), next PIN unlock (FIDO root) and next login (admin hash).
 */
#include <stdio.h>
#include <string.h>

#include "atecc.h"
#include "esp_log.h"
#include "esp_random.h"
#include "fk_secure.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

static const char *TAG = "fk_prov";

/* Config bytes 16..127 as read from this chip (atecc-cfgdump.txt, 2026-12-15). */
static const uint8_t k_factory_cfg_16_127[112] = {
    0xC0, 0x00, 0x00, 0x00, 0x83, 0x20, 0x87, 0x20, 0x8F, 0x20, 0xC4, 0x8F, 0x8F, 0x8F, 0x8F, 0x8F,
    0x9F, 0x8F, 0xAF, 0x8F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xAF, 0x8F, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x55, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0x00, 0x33, 0x00, 0x33, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00,
    0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x1C, 0x00,
};
#define CFG_LOCKVALUE 86
#define CFG_LOCKCONFIG 87

static void zero(void *p, size_t n) { mbedtls_platform_zeroize(p, n); }

static bool ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

static bool verify_sig(const uint8_t pub[64], const uint8_t digest[32], const uint8_t sig[64]) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point q;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    uint8_t pt[65];
    pt[0] = 0x04;
    memcpy(pt + 1, pub, 64);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
              mbedtls_ecp_point_read_binary(&grp, &q, pt, sizeof(pt)) == 0 &&
              mbedtls_ecp_check_pubkey(&grp, &q) == 0 &&
              mbedtls_mpi_read_binary(&r, sig, 32) == 0 && mbedtls_mpi_read_binary(&s, sig + 32, 32) == 0 &&
              mbedtls_ecdsa_verify(&grp, digest, 32, &q, &r, &s) == 0;
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

/* esp TRNG XOR chip random (needs the config lock). */
static bool fresh_secret(uint8_t out[32]) {
    uint8_t c[32];
    if (atecc_random(c) != ESP_OK) return false;
    esp_fill_random(out, 32);
    for (int i = 0; i < 32; i++) out[i] ^= c[i];
    zero(c, sizeof(c));
    return true;
}

#define FAIL(...) do { snprintf(msg, msg_len, __VA_ARGS__); ESP_LOGE(TAG, "%s", msg); e = ESP_FAIL; goto out; } while (0)

esp_err_t fk_provision_run(const uint8_t web_secret[32], bool dry_run, char *msg, size_t msg_len) {
    esp_err_t e = ESP_OK;
    uint8_t cfg[128] = {0}, sn[9] = {0}, chal[32], a[32], b[32], kdev[32] = {0}, pub[64] = {0}, sig[64];
    bool kdev_known = false;
    msg[0] = 0;

    if (!atecc_ready() || !atecc_serial(sn)) FAIL("chip not detected");
    if (fk_chip_provisioned() && fk_identity_recorded()) FAIL("already provisioned; nothing to do");
    if (atecc_refresh_lock_state() != ESP_OK) FAIL("lock state read failed");

    /* 0: web secret must open the defaults blob of THIS firmware. */
    fk_challenge("FK-DEFAULTS-V1", NULL, 0, NULL, 0, chal);
    fk_sw_mac(web_secret, FK_SLOT_WEB, chal, sn, a);
    bool match = fk_defaults_check_key_mac(a);
    zero(a, sizeof(a));
    if (!match) FAIL("web secret does not match this firmware's defaults blob: nothing written");

    /* 1: config compare (bytes 0..15 are serial/revision and are not compared). */
    if (atecc_read_config(cfg) != ESP_OK) FAIL("config read failed");
    {
        uint8_t want[112];
        memcpy(want, k_factory_cfg_16_127, sizeof(want));
        if (atecc_config_locked()) want[CFG_LOCKCONFIG - 16] = 0x00;
        if (atecc_data_locked()) want[CFG_LOCKVALUE - 16] = 0x00;
        for (int i = 0; i < 112; i++) {
            if (cfg[16 + i] != want[i])
                FAIL("config byte %d is 0x%02X, expected 0x%02X: unknown layout, nothing written",
                     16 + i, cfg[16 + i], want[i]);
        }
    }
    if (dry_run) {
        snprintf(msg, msg_len,
                 "dry run OK: web secret matches the defaults blob; config matches the factory layout; "
                 "config locked=%s, data locked=%s; next: %s",
                 atecc_config_locked() ? "yes" : "no", atecc_data_locked() ? "yes" : "no",
                 !atecc_config_locked() ? "lock config, write slots 3/4/5, lock data, genkey slot 0"
                 : !atecc_data_locked() ? "write slots 3/4/5, lock data, genkey slot 0"
                                        : "genkey slot 0, verify and store the provisioning record");
        goto out;
    }

    /* 2: LOCK CONFIG (irreversible). */
    if (!atecc_config_locked()) {
        ESP_LOGW(TAG, "step 2: locking the config zone (CRC-checked)");
        if (atecc_lock_config_crc(cfg) != ESP_OK) FAIL("config lock failed (CRC mismatch or I2C error); chip unchanged if CRC mismatch");
        if (atecc_refresh_lock_state() != ESP_OK || !atecc_config_locked()) FAIL("config lock not confirmed by read-back");
    }

    /* 3: random must be real now. */
    if (atecc_random(a) != ESP_OK) FAIL("random after config lock failed");
    zero(a, sizeof(a));

    /* 4 + 5: slots and data lock. */
    if (!atecc_data_locked()) {
        ESP_LOGW(TAG, "step 4: writing slots 4, 3, 5");
        if (!fresh_secret(a)) FAIL("random for slot 4 failed");
        e = atecc_write_slot32(FK_SLOT_DISCARD, a);
        zero(a, sizeof(a));
        if (e != ESP_OK) FAIL("slot 4 write failed");
        if (atecc_write_slot32(FK_SLOT_WEB, web_secret) != ESP_OK) FAIL("slot 3 write failed");
        if (!fresh_secret(kdev)) FAIL("random for slot 5 failed");
        kdev_known = true;
        if (atecc_write_slot32(FK_SLOT_DEVICE, kdev) != ESP_OK) FAIL("slot 5 write failed");

        /* Pre-lock check: a wrong MAC aborts before the data lock; "not allowed yet" is fine. */
        fk_challenge("FK-PROV-CHECK", NULL, 0, NULL, 0, chal);
        if (atecc_mac(FK_SLOT_WEB, chal, a) == ESP_OK) {
            fk_sw_mac(web_secret, FK_SLOT_WEB, chal, sn, b);
            if (!ct_eq(a, b, 32)) FAIL("pre-lock MAC of slot 3 does not match: data NOT locked, run again");
            fk_sw_mac(kdev, FK_SLOT_DEVICE, chal, sn, b);
            if (atecc_mac(FK_SLOT_DEVICE, chal, a) != ESP_OK || !ct_eq(a, b, 32))
                FAIL("pre-lock MAC of slot 5 does not match: data NOT locked, run again");
            ESP_LOGI(TAG, "pre-lock MAC check OK");
        } else {
            ESP_LOGW(TAG, "MAC not available before the data lock; verifying after it");
        }
        ESP_LOGW(TAG, "step 5: locking the data zone");
        if (atecc_lock_data() != ESP_OK) FAIL("data lock failed; run the action again");
        if (atecc_refresh_lock_state() != ESP_OK || !atecc_data_locked()) FAIL("data lock not confirmed by read-back");
    }
    /* Slot 0 key after the data lock (factory SlotConfig 0x2083 allows GenKey on a locked
     * slot). On a resumed run it is simply generated again: nothing uses it yet. */
    if (atecc_genkey(FK_SLOT_IDENTITY, pub) != ESP_OK) FAIL("genkey slot 0 failed (run the action again)");

    /* 6: verification after the lock (the "read-back" for secret slots). */
    fk_challenge("FK-PROV-VERIFY", NULL, 0, NULL, 0, chal);
    if (atecc_mac(FK_SLOT_WEB, chal, a) != ESP_OK) FAIL("verify: MAC slot 3 failed");
    fk_sw_mac(web_secret, FK_SLOT_WEB, chal, sn, b);
    if (!ct_eq(a, b, 32)) FAIL("verify: slot 3 does not hold the web secret; do NOT use the chip, keep v1 storage");
    if (atecc_mac(FK_SLOT_DEVICE, chal, a) != ESP_OK) FAIL("verify: MAC slot 5 failed");
    if (kdev_known) {
        fk_sw_mac(kdev, FK_SLOT_DEVICE, chal, sn, b);
        if (!ct_eq(a, b, 32)) FAIL("verify: slot 5 does not hold the device key");
    } else {
        if (atecc_mac(FK_SLOT_DEVICE, chal, b) != ESP_OK || !ct_eq(a, b, 32)) FAIL("verify: slot 5 MAC not stable");
        uint8_t w[32];
        (void)atecc_mac(FK_SLOT_WEB, chal, w);
        bool same = ct_eq(a, w, 32);
        zero(w, sizeof(w));
        if (same) FAIL("verify: slot 5 equals slot 3");
    }
    fk_challenge("FK-ID-SELFTEST", pub, 64, NULL, 0, chal);
    if (atecc_sign(FK_SLOT_IDENTITY, chal, sig) != ESP_OK) FAIL("verify: slot 0 sign failed");
    if (!verify_sig(pub, chal, sig)) FAIL("verify: slot 0 signature does not verify");
    {
        uint32_t c = 0;
        if (atecc_counter_read(FK_COUNTER_FIDO, &c) != ESP_OK) FAIL("verify: counter read failed");
    }

    /* 7: provisioning record. */
    {
        nvs_handle_t h;
        if (nvs_open("fk_chip", NVS_READWRITE, &h) != ESP_OK) FAIL("NVS open failed (chip is locked and verified; run again)");
        e = nvs_set_blob(h, "id_pub", pub, sizeof(pub));
        if (e == ESP_OK) e = nvs_set_u8(h, "ver", 1);
        if (e == ESP_OK) e = nvs_set_u8(h, "prov", 1);
        if (e == ESP_OK) e = nvs_commit(h);
        nvs_close(h);
        if (e != ESP_OK) FAIL("NVS write failed (chip is locked and verified; run again)");
    }
    snprintf(msg, msg_len, "provisioned and verified; the device restarts now, then TOTP/Wi-Fi migrate at boot, "
                           "the FIDO root at the next PIN unlock and the admin hash at the next login");
    ESP_LOGW(TAG, "provisioning complete");

out:
    zero(kdev, sizeof(kdev));
    zero(a, sizeof(a));
    zero(b, sizeof(b));
    zero(chal, sizeof(chal));
    return e;
}
