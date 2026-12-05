#![forbid(unsafe_code)]
//! Control Plane API (Management + Clash-compatible REST/WebSocket) and Prometheus `/metrics`.

pub mod clash;
pub mod management;
pub mod metrics;

pub use clash::ApiServer;
pub use management::{ControlPlane, DynamicUser, HealthInfo, TrafficStat};
pub use metrics::{MetricsRegistry, probe_process_resources};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;
    use zurvan_common::{ConnectionTracker, TrackerConfig};

    use super::*;

    async fn http_request(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn control_plane_manages_users_billing_metrics_and_ws_feed() {
        let tracker = ConnectionTracker::new(TrackerConfig::default());
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.observe_handshake(Duration::from_millis(12));
        metrics
            .splice_offloads
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);

        let cp = ControlPlane::new(
            Arc::clone(&tracker),
            Arc::clone(&metrics),
            None,
            Some("secret-token".to_owned()),
        );

        // Unauthorized request is rejected.
        let server = ApiServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&cp))
            .await
            .unwrap();
        let addr = server.local_addr();
        let cancel = CancellationToken::new();
        let srv_task = tokio::spawn(server.serve(cancel.clone()));

        let unauth =
            http_request(addr, "GET /connections HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        // Dynamic user add + traffic recording + resettable billing stats.
        let add_body = r#"{"id":"alice","inbound_tag":"vless-in","credential":"uuid-1"}"#;
        let add_req = format!(
            "POST /api/v1/users HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\n\r\n{add_body}",
            add_body.len()
        );
        let add_resp = http_request(addr, &add_req).await;
        assert!(add_resp.starts_with("HTTP/1.1 200 OK"));
        cp.record_user_traffic("alice", 1024, 4096);

        let stats_resp = http_request(
            addr,
            "GET /api/v1/stats/users?reset=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\n\r\n",
        )
        .await;
        assert!(stats_resp.contains("1024"));
        assert!(stats_resp.contains("4096"));
        // Second query after reset=true returns 0.
        let stats_after = cp.query_user_stats(false);
        assert_eq!(stats_after[0].bytes_up, 0);
        assert_eq!(stats_after[0].bytes_down, 0);

        // Prometheus /metrics export includes offload + histogram metrics.
        let prom = http_request(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\n\r\n",
        )
        .await;
        assert!(prom.contains("zurvan_offload_splice_total 7"));
        assert!(prom.contains("zurvan_handshake_duration_ms_bucket{le=\"25\"} 1"));

        // Live WebSocket /ws/traffic feed streams JSON frames.
        let ws_url = format!("ws://{addr}/ws/traffic");
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let frame = ws.next().await.unwrap().unwrap();
        assert!(frame.to_text().unwrap().contains("\"up\""));

        cancel.cancel();
        srv_task.await.unwrap();
    }
}
