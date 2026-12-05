#ifndef PROXYTAP_TRANSPARENT_BRIDGE_H
#define PROXYTAP_TRANSPARENT_BRIDGE_H

#include <stdint.h>

// Non-negative status codes returned by `proxytap_transparent_*` FFI functions.
#define PT_STATUS_OK 0
#define PT_STATUS_NOT_IN_APPLICATIONS 1
#define PT_STATUS_NOT_INSTALLED 2
#define PT_STATUS_NEEDS_APPROVAL 3
#define PT_STATUS_STOPPED 4
#define PT_STATUS_STARTING 5
#define PT_STATUS_RUNNING 6

// Negative structured error codes returned by `proxytap_transparent_*` FFI functions.
// When returning any negative code, `out_error` optionally receives raw technical
// diagnostic detail (e.g. NSError domain/code or extension error string) — never localized prose.
#define PT_ERR_UNKNOWN (-1)
#define PT_ERR_ACTIVATE_TIMEOUT (-2)
#define PT_ERR_ACTIVATE_FAILED (-3)
#define PT_ERR_LOAD_CONFIG_TIMEOUT (-4)
#define PT_ERR_LOAD_CONFIG_FAILED (-5)
#define PT_ERR_PERMISSION_DENIED (-6)
#define PT_ERR_SAVE_PREFS_TIMEOUT (-7)
#define PT_ERR_SAVE_PREFS_FAILED (-8)
#define PT_ERR_RELOAD_PREFS_TIMEOUT (-9)
#define PT_ERR_RELOAD_PREFS_FAILED (-10)
#define PT_ERR_SYNC_TIMEOUT (-11)
#define PT_ERR_SYNC_NO_ACK (-12)
#define PT_ERR_SYNC_INVALID_RESPONSE (-13)
#define PT_ERR_SYNC_REJECTED (-14)
#define PT_ERR_SYNC_FAILED (-15)
#define PT_ERR_EMPTY_CONFIG (-16)
#define PT_ERR_INVALID_UTF8 (-17)
#define PT_ERR_START_TUNNEL_FAILED (-18)
#define PT_ERR_TUNNEL_DISCONNECTED (-19)
#define PT_ERR_STOP_UNHEALTHY_TIMEOUT (-20)
#define PT_ERR_WAIT_DISCONNECT_TIMEOUT (-21)
#define PT_ERR_NOT_CONFIGURED (-22)
#define PT_ERR_NOT_CONNECTED (-23)
#define PT_ERR_STOP_TIMEOUT (-24)
#define PT_ERR_EXTENSION_VERSION_MISMATCH (-25)

int32_t proxytap_transparent_status(char **out_error);
int32_t proxytap_transparent_install(char **out_error);
int32_t proxytap_transparent_start(const char *config_json, char **out_error);
int32_t proxytap_transparent_sync(const char *config_json, char **out_error);
int32_t proxytap_transparent_stop(char **out_error);
void proxytap_open_network_extension_settings(void);
void proxytap_free_c_string(char *ptr);

#endif // PROXYTAP_TRANSPARENT_BRIDGE_H
