# FFI & Mobile SDK (`zurvan-ffi`)

`zurvan-ffi` compiles Zurvan Core into a C ABI shared library (`libzurvan_ffi.so` / `libzurvan_ffi.dylib` / `zurvan_ffi.dll`) or static library (`libzurvan_ffi.a`) for embedding inside **Android**, **iOS**, **Flutter**, **Electron**, **Swift**, or **C/C++** apps.

---

## Mobile Memory Profile (`--features mobile`)

Enable `--features mobile` to tune slab pools, DNS cache capacity, and worker threads for mobile memory ceilings (**`< 25 MB` RSS**, safely inside the iOS 50 MB `NEPacketTunnelProvider` limit):

```bash
cargo build --release -p zurvan-ffi --features mobile --target aarch64-linux-android
cargo build --release -p zurvan-ffi --features mobile --target armv7-linux-androideabi
```

Or use the bundled NDK packaging script:

```bash
./packaging/android/build-android.sh
```

---

## Exported C ABI Reference (`zurvan.h`)

All functions return `0` on success and non-zero error codes on failure unless returning a pointer. Strings returned as `*mut c_char` MUST be freed with `zurvan_free_string`.

| Function | Signature | Description |
| :--- | :--- | :--- |
| `zurvan_start` | `int zurvan_start(const char *config_utf8)` | Validate and start Zurvan Core with TOML/JSON/YAML config |
| `zurvan_start_live` | `int zurvan_start_live(const char *config_utf8, int bind_sockets)` | Start live runtime; set `bind_sockets = 0` for dry/TUN-only mobile lifecycle |
| `zurvan_reload` | `int zurvan_reload(const char *config_utf8)` | Wait-free `arc-swap` hot reload without dropping active sessions |
| `zurvan_attach_tun_fd` | `int zurvan_attach_tun_fd(int fd)` | Hand off an open Android `VpnService` or iOS `NEPacketTunnelProvider` TUN file descriptor |
| `zurvan_set_protect_callback` | `int zurvan_set_protect_callback(ProtectSocketCallback cb)` | Register a C callback (`int (*)(int fd)`) invoked on every outbound socket before connect (`VpnService.protect(fd)`) |
| `zurvan_set_protect_path` | `int zurvan_set_protect_path(const char *path_utf8)` | Alternative to C callback: send outbound socket FDs over a Unix domain socket via `SCM_RIGHTS` for external protection |
| `zurvan_ping_uri` | `char *zurvan_ping_uri(const char *uri_utf8, uint64_t timeout_ms)` | Probe a share URI and return JSON latency result (free with `zurvan_free_string`) |
| `zurvan_query_stats` | `char *zurvan_query_stats(void)` | Return JSON snapshot of active connections, bytes up/down, and uptime (free with `zurvan_free_string`) |
| `zurvan_set_log_callback` | `int zurvan_set_log_callback(LogCallback cb)` | Register a callback to stream structured core logs into the host app |
| `zurvan_version` | `const char *zurvan_version(void)` | Return static NUL-terminated Zurvan version string (do **not** free) |
| `zurvan_stop` | `int zurvan_stop(void)` | Gracefully cancel all active sessions and stop the runtime |
| `zurvan_free_string` | `void zurvan_free_string(char *ptr)` | Free heap strings returned by `zurvan_ping_uri` or `zurvan_query_stats` |

---

## Android Integration (`VpnService`)

1. Bundle `libzurvan_ffi.so` for `arm64-v8a` and `armeabi-v7a` under `app/src/main/jniLibs/<abi>/` (or download from GitHub Releases).
2. Register socket loop prevention before starting:
   - Either call `zurvan_set_protect_callback` forwarding to `VpnService.protect(fd)`, or
   - Call `zurvan_set_protect_path` pointing to your app's `LocalServerSocket` protect socket.
3. Build the `VpnService.Builder` interface, call `establish()`, and pass `pfd.detachFd()` to `zurvan_attach_tun_fd(fd)`.
4. Call `zurvan_start(configToml)`.
5. In `onRevoke()` / `onDestroy()`, call `zurvan_stop()`.

Reference Kotlin wrappers are included in `packaging/android/ZurvanCore.kt` and `packaging/android/ZurvanVpnService.kt`.
