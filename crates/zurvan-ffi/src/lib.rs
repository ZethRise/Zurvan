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
    runtime: tokio::runtime::Runtime,
    engine: Option<Arc<ZurvanEngine>>,
    tracker: Option<Arc<ConnectionTracker>>,
    attached_tun_fd: Option<i32>,
    protect_cb: Option<ProtectSocketCallback>,
    log_cb: Option<LogCallback>,
}

static FFI_STATE: OnceLock<Mutex<GlobalFfiState>> = OnceLock::new();

fn state() -> Option<&'static Mutex<GlobalFfiState>> {
    let profile = RuntimeTuningProfile::active();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.worker_threads)
        .enable_all()
        .build()
        .ok()?;
    Some(FFI_STATE.get_or_init(|| {
        Mutex::new(GlobalFfiState {
            runtime: rt,
            engine: None,
            tracker: None,
            attached_tun_fd: None,
            protect_cb: None,
            log_cb: None,
        })
    }))
}

/// Start the embedded Zurvan core from a TOML/JSON/YAML configuration string.
/// Returns `0` on success, non-zero error code on failure.
#[allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_start(config_utf8: *const c_char) -> c_int {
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
    let Some(lock) = state() else {
        return -4;
    };
    let Ok(mut guard) = lock.lock() else {
        return -5;
    };
    let profile = RuntimeTuningProfile::active();
    let tracker = ConnectionTracker::new(TrackerConfig {
        max_connections: profile.max_connections,
        ..TrackerConfig::default()
    });
    let start_res =
        guard
            .runtime
            .block_on(ZurvanEngine::start(parsed, Arc::clone(&tracker), false));
    match start_res {
        Ok(engine) => {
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
    let Some(lock) = state() else {
        return -4;
    };
    let Ok(guard) = lock.lock() else {
        return -5;
    };
    let Some(engine) = guard.engine.clone() else {
        return -6;
    };
    match guard.runtime.block_on(engine.reload(parsed)) {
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
    let Some(lock) = state() else {
        return -2;
    };
    let Ok(mut guard) = lock.lock() else {
        return -3;
    };
    guard.attached_tun_fd = Some(fd);
    0
}

/// Register the Android `VpnService.protect(fd)` socket protection callback.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_set_protect_callback(cb: Option<ProtectSocketCallback>) -> c_int {
    let Some(lock) = state() else {
        return -1;
    };
    let Ok(mut guard) = lock.lock() else {
        return -2;
    };
    guard.protect_cb = cb;
    0
}

/// Register a native log callback.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn zurvan_set_log_callback(cb: Option<LogCallback>) -> c_int {
    let Some(lock) = state() else {
        return -1;
    };
    let Ok(mut guard) = lock.lock() else {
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
    let Some(lock) = state() else {
        return std::ptr::null_mut();
    };
    let Ok(guard) = lock.lock() else {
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
    let Some(lock) = state() else {
        return -1;
    };
    let Ok(mut guard) = lock.lock() else {
        return -2;
    };
    if let Some(engine) = guard.engine.take() {
        let _ = guard
            .runtime
            .block_on(engine.shutdown(Duration::from_millis(500)));
    }
    guard.tracker = None;
    guard.attached_tun_fd = None;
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
        assert_eq!(zurvan_reload(cfg.as_ptr()), 0);

        let raw_stats = zurvan_query_stats();
        assert!(!raw_stats.is_null());
        // SAFETY: `raw_stats` was just allocated by `zurvan_query_stats`.
        let stats_str = unsafe { CStr::from_ptr(raw_stats) }.to_str().unwrap();
        assert!(stats_str.contains("\"running\":true"));
        assert!(stats_str.contains("\"generation\":2"));
        assert!(stats_str.contains("\"attached_tun_fd\":42"));
        zurvan_free_string(raw_stats);

        assert_eq!(zurvan_stop(), 0);
    }
}
