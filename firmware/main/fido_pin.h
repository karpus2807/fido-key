#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "cbor_min.h"
#include "esp_err.h"
/* CTAP2.0 authenticatorClientPIN protocol 1, EXPERIMENTAL / LAB ONLY. */
void fp_init(void);
void fp_execute(const cb_value *req, uint8_t out[1024],size_t *olen);
bool fp_verify_auth(const uint8_t client_data_hash[32],const uint8_t *param,size_t len);

/* Lab web/console helpers (plaintext PIN over local admin channel). Policy: >=12 UTF-8. */
bool fp_lab_pin_is_set(void);
uint8_t fp_lab_pin_retries(void);
esp_err_t fp_lab_set_pin(const char *pin);
esp_err_t fp_lab_change_pin(const char *old_pin, const char *new_pin);
/* Non-mutating: true if pin opens the stored record (no retry decrement, no unlock). */
bool fp_lab_pin_matches(const char *pin);
/* Persisted "user has set their own PIN" flag (NVS fido_lab/pin_custom).
 * Returns -1 if never recorded (legacy device), else 0/1. */
int fp_lab_custom_get(void);
void fp_lab_custom_set(bool custom);
