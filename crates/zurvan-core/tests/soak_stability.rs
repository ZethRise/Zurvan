//! Phase 39: Accelerated high-churn stability & zero-leak soak regression harness.
//!
//! Simulates 10,000 rapid sessions interleaved with 25 live hot reloads and anti-DoS
//! rate-limit bucket churn, proving exact zero leaked sessions, tasks, and IP buckets.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zurvan_common::{
    Address, ConnectionTracker, Network, RootCancellation, SessionMeta, TrackerConfig,
};
use zurvan_config::{ConfigFormat, load_from_str};
use zurvan_core::{AntiDosConfig, AntiDosGuard, ZurvanEngine};

#[tokio::test]
async fn soak_10k_sessions_with_25_live_reloads_leaks_zero_state() {
    let base = r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 19090

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
    let cfg = load_from_str(base, Some(ConfigFormat::Toml)).unwrap();
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg.clone(), Arc::clone(&tracker), false)
        .await
        .unwrap();
    let anti_dos = AntiDosGuard::new(AntiDosConfig {
        max_conns_per_ip: 1024,
        max_handshakes_per_window: 10_000,
        rate_window: Duration::from_secs(1),
    });

    let root = RootCancellation::new();
    let svc = root.child_service("mixed-in");
    let t0 = Instant::now();

    for round in 0..25 {
        for i in 0..400_u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (round % 250) as u8, (i % 250) as u8));
            let _permit = anti_dos.try_accept(ip, t0);
            let meta = SessionMeta::new(
                Network::Tcp,
                std::net::SocketAddr::new(ip, 40_000 + (i as u16 % 10_000)),
                Address::from_domain("soak.example.com", 443),
                "mixed-in",
            );
            let cancel = svc.child_connection(meta.id);
            let guard = tracker.try_register(meta, cancel).unwrap();
            guard.counters().record_up(512);
            guard.counters().record_down(1024);
            drop(guard);
        }
        engine.reload(cfg.clone()).await.unwrap();
    }

    let snap = tracker.snapshot();
    assert_eq!(snap.active_connections, 0);
    assert_eq!(snap.tracked_entries, 0);
    assert_eq!(snap.active_tasks, 0);
    assert_eq!(snap.total_connections, 10_000);
    assert_eq!(snap.total_bytes_up, 10_000 * 512);
    assert_eq!(snap.total_bytes_down, 10_000 * 1024);

    // Reap all idle anti-DoS IP buckets after window expiry -> exact 0.
    let _ = anti_dos.reap_idle(t0 + Duration::from_secs(2));
    assert_eq!(anti_dos.tracked_ips(), 0);
    assert_eq!(engine.shutdown(Duration::from_millis(100)).await, 0);
}
