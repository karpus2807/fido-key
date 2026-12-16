#pragma once
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Default user/password come from the encrypted defaults blob (fk_secure.h). */

esp_err_t admin_store_init(void);

/* User name = the default from the defaults blob (not checked while it is locked). */
bool admin_check_login(const char *user, const char *pass);
bool admin_is_default_password(void);
esp_err_t admin_change_password(const char *old_pass, const char *new_pass);

/* Session tokens live in RAM (lost on reboot). */
bool admin_session_create(char *token_out, size_t token_len);
bool admin_session_valid(const char *token);
void admin_session_destroy(const char *token);
void admin_session_touch(const char *token);

#ifdef __cplusplus
}
#endif
