#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Watch the on-board BOOT button (GPIO0, active-low) after reset.
 * A hold that starts within ~5 s of firmware start and lasts 10 s
 * then release, erases NVS and restarts both boards. The display shows a
 * 10..1 countdown, then "Release BOOT". A short press never triggers a wipe.
 * There is no PIN gate and no UART or display wipe path.
 * After a wipe the S3 asks the display to reboot (UART command with
 * a magic token) and, on the next software restart, shows a short
 * confirmation once the display is back. */
void factory_reset_start(void);

/* Call after uart_link_init(). On the first software restart after a
 * BOOT-hold wipe, waits for the display and shows the confirmation. */
void factory_reset_boot_confirm(void);

#ifdef __cplusplus
}
#endif
