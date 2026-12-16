#pragma once
/*
 * Fidokey chip-backed secrets (SUR-57).
 *
 * Slot plan on the ATECC608B (factory config kept unchanged, see the runbook):
 *   slot 0  P-256 identity key, generated inside the chip (GenKey), never readable.
 *   slot 3  web-panel key (32 B, host-provided at provisioning, also kept offline on hp-PC
 *           because the build tool needs it to encrypt the defaults blob). Used only
 *           through the MAC command: unlocks the defaults blob (admin user/password,
 *           SoftAP default, FIDO default PIN, TLS private key) and keys the admin hash.
 *   slot 4  32 B chip random, written once and discarded (makes the encrypted read of
 *           slot 3 useless, because nobody knows this key).
 *   slot 5  device key (32 B chip random, no backup). Used only through MAC: the FIDO
 *           root v2 wrap (PIN goes into the chip call) and the TOTP / Wi-Fi data key.
 *   counter 1  monotonic FIDO signature counter.
 * Derived keys live in internal RAM only and are never logged.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "nvs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FK_SLOT_IDENTITY 0
#define FK_SLOT_WEB      3
#define FK_SLOT_DISCARD  4
#define FK_SLOT_DEVICE   5
#define FK_COUNTER_FIDO  1

typedef enum {
    FK_DEF_ADMIN_USER = 1,
    FK_DEF_ADMIN_PASS = 2,
    FK_DEF_AP_PASS = 3,
    FK_DEF_AP_LEGACY = 4,
    FK_DEF_FIDO_PIN = 5,
    FK_DEF_FIDO_LEGACY_PIN = 6, /* previous default PIN, recognised as "not custom" */
    FK_DEF_TLS_KEY = 7,
    FK_DEF_AP_LEGACY2 = 8,      /* older SoftAP default, recognised and replaced */
    FK_DEF_ADMIN_LEGACY = 9,    /* previous admin default, shown as "default password" */
    FK_DEF_MAX = 10,
} fk_default_id_t;

/* Call once after atecc_init() and before fc_init()/totp/admin/net. Never writes the chip. */
void fk_secure_init(void);

/* Chip present, both zones locked and provisioned by this firmware (fk_chip/prov = 1). */
bool fk_chip_provisioned(void);
/* Slot-0 public key stored in NVS by the provisioning action. */
bool fk_identity_recorded(void);
/* Provisioned earlier but the chip is now missing or failing (fallback mode). */
bool fk_chip_failed(void);
/* The TOTP / Wi-Fi data key is available. */
bool fk_seal_ready(void);

/* Defaults decrypted from the embedded blob, or NULL when unavailable (chip not
 * provisioned / missing). Strings are NUL terminated and live in internal RAM. */
const char *fk_default(fk_default_id_t id);
size_t fk_default_len(fk_default_id_t id); /* includes the trailing NUL */
bool fk_defaults_available(void);

/* AES-256-GCM sealed NVS blob: "FKS2" | iv[12] | tag[16] | ciphertext. The key name is
 * authenticated, so a sealed value cannot be moved to another key. No commit. */
esp_err_t fk_seal_write(nvs_handle_t h, const char *key, const void *plain, size_t len);
/* ESP_ERR_NVS_NOT_FOUND if missing, ESP_ERR_INVALID_STATE if the key is unavailable,
 * ESP_ERR_INVALID_CRC if authentication fails. */
esp_err_t fk_seal_read(nvs_handle_t h, const char *key, void *plain, size_t cap, size_t *out_len);

/* FIDO root v2: chip part of the wrap key; the PIN hash goes into the chip call. */
bool fk_root_chip_part(const uint8_t salt[16], const uint8_t pin_hash[16], uint8_t out[32]);
/* Admin password v2 hash: MAC over SHA-256("FK-ADMIN-V1" || salt || password). */
bool fk_admin_chip_hash(const uint8_t salt[16], const char *pass, uint8_t out[32]);
/* Monotonic counter 1. */
bool fk_counter_read(uint32_t *v);
bool fk_counter_increment(uint32_t *v);

/* esp_fill_random XOR chip random (when the chip is provisioned). */
void fk_random_mix(uint8_t *buf, size_t n);
bool fk_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *info, size_t info_len, uint8_t out[32]);

/* TLS identity for the HTTPS panel: the original key from the defaults blob (with the
 * embedded certificate) or a device-generated P-256 key/cert kept in encrypted NVS. */
bool fk_tls_get(const unsigned char **cert, size_t *cert_len,
                const unsigned char **key, size_t *key_len, const char **source);

/* JSON object (no secrets). Returns bytes written or -1. */
int fk_status_json(char *buf, size_t n);

/* One-shot provisioning (fk_provision.c). The web layer checks admin session, HTTPS and
 * the PIN unlock. web_secret = the 32-byte slot-3 key. dry_run reads and checks only. */
esp_err_t fk_provision_run(const uint8_t web_secret[32], bool dry_run, char *msg, size_t msg_len);

/* Internal helpers shared with fk_provision.c */
void fk_sw_mac(const uint8_t key[32], uint16_t slot, const uint8_t challenge[32],
               const uint8_t sn[9], uint8_t out[32]);
void fk_challenge(const char *label, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                  uint8_t out[32]);
bool fk_defaults_check_key_mac(const uint8_t mac[32]);

#ifdef __cplusplus
}
#endif
