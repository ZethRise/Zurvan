//! Integration tests for TCP handshake ping (`tcping`) and live end-to-end
//! Real Delay (`HTTP 204`) probing through a VLESS tunnel.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Inbound, Result, SessionMeta, ZurvanError,
};
use zurvan_core::{ParsedPingUrl, real_delay_ping, tcp_ping};
use zurvan_proto::{
    SessionHandler, VlessInbound, VlessOutbound, VlessOutboundConfig, VlessSecurity,
    VlessServerSecurity, VlessTransport, VlessUserTable,
};

struct LocalForwarder;

impl SessionHandler for LocalForwarder {
    fn handle_tcp(
        &self,
        meta: SessionMeta,
        mut inbound_stream: BoxedStream,
        _cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut upstream = tokio::net::TcpStream::connect(meta.destination.to_string())
                .await
                .map_err(ZurvanError::Io)?;
            let _ = tokio::io::copy_bidirectional(&mut inbound_stream, &mut upstream)
                .await
                .map_err(ZurvanError::Io)?;
            Ok(())
        })
    }

    fn handle_udp(
        &self,
        _meta: SessionMeta,
        _client_pkt: BoxedPacketConn,
        _cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn parses_http_https_and_ipv6_ping_urls() {
    let a = ParsedPingUrl::parse("http://www.gstatic.com/generate_204").unwrap();
    assert!(!a.tls);
    assert_eq!(a.host, "www.gstatic.com");
    assert_eq!(a.port, 80);
    assert_eq!(a.path, "/generate_204");

    let b = ParsedPingUrl::parse("https://cp.cloudflare.com/generate_204").unwrap();
    assert!(b.tls);
    assert_eq!(b.host, "cp.cloudflare.com");
    assert_eq!(b.port, 443);
    assert_eq!(b.path, "/generate_204");

    let c = ParsedPingUrl::parse("http://[::1]:8080/ping").unwrap();
    assert!(!c.tls);
    assert_eq!(c.host, "::1");
    assert_eq!(c.port, 8080);
    assert_eq!(c.path, "/ping");
}

#[tokio::test]
async fn tcp_ping_measures_live_listener_and_reports_closed_port_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        for _ in 0..2 {
            let _ = listener.accept().await;
        }
    });

    let ok = tcp_ping("local", "127.0.0.1", addr.port(), Duration::from_secs(2), 2).await;
    assert_eq!(ok.sent, 2);
    assert_eq!(ok.received, 2);
    assert!(ok.avg_ms.is_some());
    assert!(ok.error.is_none());
    let _ = accept_task.await;

    // Closed ephemeral port should fail cleanly.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let fail = tcp_ping(
        "closed",
        "127.0.0.1",
        closed_port,
        Duration::from_millis(500),
        1,
    )
    .await;
    assert_eq!(fail.received, 0);
    assert!(fail.avg_ms.is_none());
    assert!(fail.error.is_some());
}

#[tokio::test]
async fn real_delay_ping_tunnels_http_204_through_live_vless_proxy() {
    // 1. Local HTTP 204 server
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut req = [0_u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    // 2. Local VLESS server
    let vless_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let uuid_str = "005eb207-839f-4e13-95ea-274ccb863d24";
    let uuid_bytes = *uuid::Uuid::parse_str(uuid_str).unwrap().as_bytes();
    let mut table = VlessUserTable::new();
    table
        .insert_uuid_str("tester".to_owned(), uuid_str, None)
        .unwrap();

    let vless_in = VlessInbound::new(
        "vless-in".to_owned(),
        format!("127.0.0.1:{vless_port}").parse().unwrap(),
        table,
        VlessServerSecurity::None,
        Arc::new(LocalForwarder),
    );
    let cancel = CancellationToken::new();
    let in_cancel = cancel.clone();
    tokio::spawn(async move {
        let _ = vless_in.start(in_cancel).await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 3. VLESS outbound -> real_delay_ping -> HTTP 204
    let vless_out = VlessOutbound::new(VlessOutboundConfig {
        tag: "vless-node".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: vless_port,
        uuid: uuid_bytes,
        flow: None,
        encryption: None,
        security: VlessSecurity::None,
        transport: VlessTransport::Raw,
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();

    let url = format!("http://127.0.0.1:{}/generate_204", http_addr.port());
    let res = real_delay_ping(&vless_out, &url, Duration::from_secs(3)).await;
    assert_eq!(res.tag, "vless-node");
    assert_eq!(res.status_code, Some(204));
    assert!(res.rtt_ms.is_some());
    assert!(res.error.is_none());

    cancel.cancel();
}
