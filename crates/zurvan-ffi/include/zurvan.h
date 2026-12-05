#ifndef ZURVAN_FFI_H
#define ZURVAN_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*zurvan_protect_socket_cb)(int fd);
typedef void (*zurvan_log_cb)(int level, const char *message);

/** Start Zurvan core from a UTF-8 TOML/JSON/YAML config string. Returns 0 on success. */
int zurvan_start(const char *config_utf8);

/** Transactionally hot-reload Zurvan core with a new UTF-8 config string. Returns 0 on success. */
int zurvan_reload(const char *config_utf8);

/** Attach a platform-owned TUN file descriptor (Android VpnService / iOS NEPacketTunnelProvider). */
int zurvan_attach_tun_fd(int fd);

/** Register Android VpnService.protect(fd) socket callback. */
int zurvan_set_protect_callback(zurvan_protect_socket_cb cb);

/** Register a native log callback. */
int zurvan_set_log_callback(zurvan_log_cb cb);

/** Query runtime stats as a newly allocated JSON string. Free with zurvan_free_string(). */
char *zurvan_query_stats(void);

/** Gracefully stop Zurvan core and drain active sessions. Returns 0 on success. */
int zurvan_stop(void);

/** Release a string returned by zurvan_query_stats(). */
void zurvan_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* ZURVAN_FFI_H */
