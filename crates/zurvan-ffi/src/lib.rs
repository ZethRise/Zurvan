//! Cross-platform mobile & desktop FFI SDK (`C ABI` + Rust handle) for iOS, Android, macOS,
//! Windows, and Linux GUI clients.
//!
//! Narrowly scoped `#[allow(unsafe_code)]` is isolated strictly to `extern "C"` FFI entry points
//! with explicit `// SAFETY:` contracts.

use std::ffi::{CStr, CString, c_char, c_int};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::Serialize;
use zurvan_common::{ConnectionTracker, TrackerConfig};
use zurvan_config::{ConfigFormat, load_from_str};
use zurvan_core::ZurvanEngine;

/// Android `VpnService.protect(fd)` callback signature.
pub type ProtectSocketCallback = extern "C" fn(fd: c_int) -> c_int;
/// Native log sink callback signature.
pub type LogCallback = extern "C" fn(level: c_int, message: *const c_char);

/// Resource limits tuned for mobile Network Extension memory ceilings (iOS 50 MB cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuntimeTuningProfile {
    pub worker_threads: usize,
    pub max_connections: usize,
    pub dns_cache_entries: usize,
    pub max_slab_buffers_per_bucket: usize,
    pub mobile_mode: bool,
}

impl RuntimeTuningProfile {
    /// Returns the active compile-time tuning profile (`--features mobile` vs desktop/server).
    pub const fn active() -> Self {
        if cfg!(feature = "mobile") {
            Self::mobile()
        } else {
            Self::desktop()
        }
    }

    /// Strict low-RSS profile designed to stay under `< 25 MB` on iOS/Android.
    pub const fn mobile() -> Self {
        Self {
            worker_threads: 2,
            max_connections: 2_048,
            dns_cache_entries: 4_096,
            max_slab_buffers_per_bucket: 16,
            mobile_mode: true,
        }
    }

    /// Standard desktop/server profile.
    pub const fn desktop() -> Self {
        Self {
            worker_threads: 4,
            max_connections: 65_536,
            dns_cache_entries: 65_536,
            max_slab_buffers_per_bucket: 64,
            mobile_mode: false,
        }
    }
}

/// JSON-serializable runtime statistics returned by `zurvan_query_stats`.
#[derive(Debug, Clone, Serialize)]
pub struct FfiStatsSnapshot {
    pub running: bool,
    pub generation: u64,
    pub active_connections: usize,
    pub total_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub attached_tun_fd: Option<i32>,
    pub tuning: RuntimeTuningProfile,
}

struct GlobalFfiState {
    engine: Option<Arc<ZurvanEngine>>,
    tracker: Option<Arc<ConnectionTracker>>,
    attached_tun_fd: Option<i32>,
    protect_cb: Option<ProtectSocketCallback>,
    log_cb: Option<LogCallback>,
}

static FFI_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static FFI_STATE: OnceLock<Mutex<GlobalFfiState>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    if let Some(rt) = FFI_RUNTIME.get() {
        return Some(rt);
    }
    let profile = RuntimeTuningProfile::active();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.worker_threads)
        .enable_all()
        .build()
        .ok()?;
    Some(FFI_RUNTIME.get_or_init(|| rt))
}

fn state() -> &'static Mutex<GlobalFfiState> {
    FFI_STATE.get_or_init(|| {
        Mutex::new(GlobalFfiState {
            engine: None,
            tracker: None,
            attached_tun_fd: None,
            protect_cb: None,
            log_cb: None,
        })
    })
}

/// Start the embedded Zurvan core from a TOML/JSON/YAML configuration string (control-plane mode).
/// For live listeners and Android `VpnService` TUN mode, call [`zurvan_start_live`] with `bind_sockets = 1`.
/// Returns `0` on success, non-zero error code on failure.
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_start(config_utf8: *const c_char) -> c_int {
    zurvan_start_live(config_utf8, 0)
}

/// Start the embedded Zurvan core from a TOML/JSON/YAML configuration string, optionally binding
/// live inbound listeners and attached Android/iOS TUN descriptors (`bind_sockets != 0`).
/// Returns `0` on success, non-zero error code on failure.
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_start_live(config_utf8: *const c_char, bind_sockets: c_int) -> c_int {
    if config_utf8.is_null() {
        return -1;
    }
    // SAFETY: Caller guarantees `config_utf8` is a valid NUL-terminated UTF-8 C string.
    let Ok(cfg_str) = unsafe { CStr::from_ptr(config_utf8) }.to_str() else {
        return -2;
    };
    let Ok(parsed) = load_from_str(cfg_str, None) else {
        return -3;
    };
    let Some(rt) = runtime() else {
        return -4;
    };
    // Shut down any previously running engine outside the lock to prevent listener leaks.
    let prev_engine = {
        let Ok(mut guard) = state().lock() else {
            return -5;
        };
        guard.engine.take()
    };
    if let Some(old) = prev_engine {
        let _ = rt.block_on(old.shutdown(Duration::from_millis(500)));
    }

    let profile = RuntimeTuningProfile::active();
    let tracker = ConnectionTracker::new(TrackerConfig {
        max_connections: profile.max_connections,
        ..TrackerConfig::default()
    });
    let start_res = rt.block_on(ZurvanEngine::start(
        parsed,
        Arc::clone(&tracker),
        bind_sockets != 0,
    ));
    match start_res {
        Ok(engine) => {
            let Ok(mut guard) = state().lock() else {
                return -5;
            };
            guard.engine = Some(Arc::new(engine));
            guard.tracker = Some(tracker);
            0
        }
        Err(_) => -6,
    }
}

/// Transactionally reload the running Zurvan core with a new configuration string.
/// Returns `0` on success, non-zero error code on failure.
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_reload(config_utf8: *const c_char) -> c_int {
    if config_utf8.is_null() {
        return -1;
    }
    // SAFETY: Caller guarantees `config_utf8` is a valid NUL-terminated UTF-8 C string.
    let Ok(cfg_str) = unsafe { CStr::from_ptr(config_utf8) }.to_str() else {
        return -2;
    };
    let Ok(parsed) =
        load_from_str(cfg_str, Some(ConfigFormat::Toml)).or_else(|_| load_from_str(cfg_str, None))
    else {
        return -3;
    };
    let Some(rt) = runtime() else {
        return -4;
    };
    let engine = {
        let Ok(guard) = state().lock() else {
            return -5;
        };
        let Some(eng) = guard.engine.clone() else {
            return -6;
        };
        eng
    };
    match rt.block_on(engine.reload(parsed)) {
        Ok(_) => 0,
        Err(_) => -7,
    }
}

/// Attach a platform-owned TUN file descriptor (Android `VpnService` / iOS `NEPacketTunnelProvider`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_attach_tun_fd(fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    let Ok(mut guard) = state().lock() else {
        return -3;
    };
    guard.attached_tun_fd = Some(fd);
    zurvan_tun::set_attached_tun_fd(Some(fd));
    0
}

/// Register the Android `VpnService.protect(fd)` socket protection callback.
///
/// The callback is invoked automatically on every non-loopback outbound TCP/UDP socket
/// before `connect()` / `bind()`. Return `0` on success, non-zero on failure.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_set_protect_callback(cb: Option<ProtectSocketCallback>) -> c_int {
    let Ok(mut guard) = state().lock() else {
        return -2;
    };
    guard.protect_cb = cb;
    match cb {
        Some(func) => {
            let protector: zurvan_net::SocketProtector = Arc::new(move |fd: i32| {
                let rc = func(fd);
                if rc == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::other(format!(
                        "VpnService.protect({fd}) callback returned error {rc}"
                    )))
                }
            });
            zurvan_net::set_socket_protector(Some(protector));
        }
        None => zurvan_net::set_socket_protector(None),
    }
    0
}

/// Configure an Android `VpnService` Unix-domain `protect_path` socket (`SCM_RIGHTS` FD passing).
/// Pass `NULL` or an empty string to clear the protector.
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_set_protect_path(path_utf8: *const c_char) -> c_int {
    if path_utf8.is_null() {
        zurvan_net::set_protect_socket_path(None);
        return 0;
    }
    // SAFETY: Caller guarantees `path_utf8` is a valid NUL-terminated UTF-8 C string.
    let Ok(path_str) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
        return -1;
    };
    if path_str.is_empty() {
        zurvan_net::set_protect_socket_path(None);
    } else {
        zurvan_net::set_protect_socket_path(Some(std::path::PathBuf::from(path_str)));
    }
    0
}

/// Probe a share URI (`vless://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `anytls://`)
/// for TCP handshake latency and return a newly allocated JSON C string.
/// The caller MUST release the returned pointer using [`zurvan_free_string`].
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_ping_uri(uri_utf8: *const c_char, timeout_ms: u64) -> *mut c_char {
    if uri_utf8.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: Caller guarantees `uri_utf8` is a valid NUL-terminated UTF-8 C string.
    let Ok(uri_str) = unsafe { CStr::from_ptr(uri_utf8) }.to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(outbound) = zurvan_config::parse_share_uri(uri_str) else {
        return CString::new("{\"error\":\"invalid share URI\"}")
            .map_or(std::ptr::null_mut(), CString::into_raw);
    };
    let Some((host, port)) = zurvan_core::extract_outbound_endpoint(&outbound) else {
        return CString::new("{\"error\":\"outbound has no remote endpoint\"}")
            .map_or(std::ptr::null_mut(), CString::into_raw);
    };
    let Some(rt) = runtime() else {
        return std::ptr::null_mut();
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 30_000));
    let res = rt.block_on(zurvan_core::tcp_ping(
        &outbound.tag,
        &host,
        port,
        timeout,
        1,
    ));
    let json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned());
    CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Return a static NUL-terminated version string (do NOT free).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_version() -> *const c_char {
    const VERSION_CSTR: &CStr = c"0.1.0";
    VERSION_CSTR.as_ptr()
}

/// Register a native log callback.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_set_log_callback(cb: Option<LogCallback>) -> c_int {
    let Ok(mut guard) = state().lock() else {
        return -2;
    };
    guard.log_cb = cb;
    0
}

/// Query runtime statistics as a newly allocated JSON C string.
/// The caller MUST release the returned pointer using [`zurvan_free_string`].
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_query_stats() -> *mut c_char {
    let Ok(guard) = state().lock() else {
        return std::ptr::null_mut();
    };
    let snap = match (&guard.engine, &guard.tracker) {
        (Some(eng), Some(tr)) => {
            let s = tr.snapshot();
            FfiStatsSnapshot {
                running: true,
                generation: eng.snapshot().generation,
                active_connections: s.active_connections,
                total_connections: s.total_connections,
                bytes_up: s.total_bytes_up,
                bytes_down: s.total_bytes_down,
                attached_tun_fd: guard.attached_tun_fd,
                tuning: RuntimeTuningProfile::active(),
            }
        }
        _ => FfiStatsSnapshot {
            running: false,
            generation: 0,
            active_connections: 0,
            total_connections: 0,
            bytes_up: 0,
            bytes_down: 0,
            attached_tun_fd: guard.attached_tun_fd,
            tuning: RuntimeTuningProfile::active(),
        },
    };
    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
    CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Gracefully stop the embedded Zurvan core and drain active sessions.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_stop() -> c_int {
    let engine = {
        let Ok(mut guard) = state().lock() else {
            return -2;
        };
        guard.tracker = None;
        guard.attached_tun_fd = None;
        guard.protect_cb = None;
        guard.engine.take()
    };
    zurvan_tun::set_attached_tun_fd(None);
    zurvan_net::set_socket_protector(None);
    if let Some(eng) = engine
        && let Some(rt) = runtime()
    {
        let _ = rt.block_on(eng.shutdown(Duration::from_millis(500)));
    }
    0
}

/// Free a string previously returned by [`zurvan_query_stats`].
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` was created by `CString::into_raw` in `zurvan_query_stats`.
        let _ = unsafe { CString::from_raw(ptr) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn mock_protect(fd: c_int) -> c_int {
        if fd == 77 { 0 } else { -1 }
    }

    #[test]
    #[allow(unsafe_code)]
    fn c_abi_lifecycle_start_reload_stats_and_stop() {
        assert_eq!(RuntimeTuningProfile::mobile().worker_threads, 2);
        assert!(RuntimeTuningProfile::mobile().mobile_mode);

        let cfg = CString::new(
            r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 1080

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#,
        )
        .unwrap();

        assert_eq!(zurvan_start(cfg.as_ptr()), 0);
        assert_eq!(zurvan_attach_tun_fd(42), 0);
        assert_eq!(zurvan_tun::attached_tun_fd(), Some(42));
        assert_eq!(zurvan_reload(cfg.as_ptr()), 0);

        // Verify Android VpnService.protect(fd) callback wires into zurvan_net::protect_raw_fd.
        assert_eq!(zurvan_set_protect_callback(Some(mock_protect)), 0);
        assert!(zurvan_net::protect_raw_fd(77).is_ok());
        assert!(zurvan_net::protect_raw_fd(99).is_err());

        // SAFETY: `zurvan_version` returns a static NUL-terminated C string.
        let ver = unsafe { CStr::from_ptr(zurvan_version()) }
            .to_str()
            .unwrap();
        assert_eq!(ver, "0.1.0");

        let raw_stats = zurvan_query_stats();
        assert!(!raw_stats.is_null());
        // SAFETY: `raw_stats` was just allocated by `zurvan_query_stats`.
        let stats_str = unsafe { CStr::from_ptr(raw_stats) }.to_str().unwrap();
        assert!(stats_str.contains("\"running\":true"));
        assert!(stats_str.contains("\"generation\":2"));
        assert!(stats_str.contains("\"attached_tun_fd\":42"));
        zurvan_free_string(raw_stats);

        assert_eq!(zurvan_stop(), 0);
        assert_eq!(zurvan_tun::attached_tun_fd(), None);
        assert!(zurvan_net::protect_raw_fd(99).is_ok());

        // Calling start twice cleanly replaces the prior engine; null/invalid ping fails safely.
        assert_eq!(zurvan_start_live(cfg.as_ptr(), 0), 0);
        assert_eq!(zurvan_start_live(cfg.as_ptr(), 0), 0);
        assert!(zurvan_ping_uri(std::ptr::null(), 500).is_null());
        let bad_uri = CString::new("not-a-valid-uri").unwrap();
        let bad_res = zurvan_ping_uri(bad_uri.as_ptr(), 500);
        assert!(!bad_res.is_null());
        // SAFETY: `bad_res` was allocated by `zurvan_ping_uri`.
        let bad_str = unsafe { CStr::from_ptr(bad_res) }.to_str().unwrap();
        assert!(bad_str.contains("invalid share URI"));
        zurvan_free_string(bad_res);
        assert_eq!(zurvan_set_protect_path(std::ptr::null()), 0);
        assert_eq!(zurvan_stop(), 0);
    }
}
