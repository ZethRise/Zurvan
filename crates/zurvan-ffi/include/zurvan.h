#ifndef ZURVAN_FFI_H
#define ZURVAN_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*zurvan_protect_socket_cb)(int fd);
typedef void (*zurvan_log_cb)(int level, const char *message);

int zurvan_start(const char *config_utf8);

int zurvan_start_live(const char *config_utf8, int bind_sockets);

int zurvan_reload(const char *config_utf8);

int zurvan_attach_tun_fd(int fd);

int zurvan_set_protect_callback(zurvan_protect_socket_cb cb);

int zurvan_set_protect_path(const char *path_utf8);

int zurvan_set_log_callback(zurvan_log_cb cb);

char *zurvan_query_stats(void);

char *zurvan_ping_uri(const char *uri_utf8, uint64_t timeout_ms);

const char *zurvan_version(void);

int zurvan_stop(void);

void zurvan_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
