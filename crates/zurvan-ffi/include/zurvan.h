#ifndef ZURVAN_FFI_H
#define ZURVAN_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*zurvan_protect_socket_cb)(int fd);
typedef void (*zurvan_log_cb)(int level, const char *message);

/** Start Zurvan core from a UTF-8 TOML/JSON/YAML config string (control-plane mode). Returns 0 on success. */
int zurvan_start(const char *config_utf8);

/**
 * Start Zurvan core from a UTF-8 TOML/JSON/YAML config string.
 * Pass bind_sockets = 1 for live inbound listeners and Android/iOS TUN mode.
 * Returns 0 on success.
 */
int zurvan_start_live(const char *config_utf8, int bind_sockets);

/** Transactionally hot-reload Zurvan core with a new UTF-8 config string. Returns 0 on success. */
int zurvan_reload(const char *config_utf8);

/** Attach a platform-owned TUN file descriptor (Android VpnService / iOS NEPacketTunnelProvider). */
int zurvan_attach_tun_fd(int fd);

/** Register Android VpnService.protect(fd) socket callback (return 0 on success). */
int zurvan_set_protect_callback(zurvan_protect_socket_cb cb);

/** Configure an Android VpnService Unix-domain protect_path socket (SCM_RIGHTS). Pass NULL to clear. */
int zurvan_set_protect_path(const char *path_utf8);

/** Register a native log callback. */
int zurvan_set_log_callback(zurvan_log_cb cb);

/** Query runtime stats as a newly allocated JSON string. Free with zurvan_free_string(). */
char *zurvan_query_stats(void);

/** Probe a share URI (vless://, etc.) and return a newly allocated JSON string. Free with zurvan_free_string(). */
char *zurvan_ping_uri(const char *uri_utf8, uint64_t timeout_ms);

/** Return a static NUL-terminated Zurvan version string (do NOT free). */
const char *zurvan_version(void);

/** Gracefully stop Zurvan core, clear TUN/protect hooks, and drain active sessions. Returns 0 on success. */
int zurvan_stop(void);

/** Release a string returned by zurvan_query_stats() or zurvan_ping_uri(). */
void zurvan_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* ZURVAN_FFI_H */
