//! Live end-to-end client-to-server VLESS test:
//! SOCKS5 Client -> Zurvan Client (MixedInbound -> VlessOutbound) ->
//! Zurvan Server (VlessInbound -> DirectOutbound) -> TCP Echo Server.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zurvan_common::{ConnectionTracker, TrackerConfig};
use zurvan_config::{ConfigFormat, load_from_str};
use zurvan_core::ZurvanEngine;

#[allow(clippy::unwrap_used)]
fn pick_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn live_socks5_to_vless_client_to_vless_server_to_echo_end_to_end() {
    // 1. Target TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0_u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
        let _ = sock.shutdown().await;
    });

    // 2. Zurvan VLESS Server (VlessInbound -> DirectOutbound)
    let vless_port = pick_free_port();
    let server_toml = format!(
        r#"
[[inbounds]]
tag = "vless-in"
type = "vless"
listen = "127.0.0.1"
listen_port = {vless_port}

[[inbounds.users]]
name = "alice"
uuid = "550e8400-e29b-41d4-a716-446655440000"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let server_cfg = load_from_str(&server_toml, Some(ConfigFormat::Toml)).unwrap();
    let server_tracker = ConnectionTracker::new(TrackerConfig::default());
    let server_engine = ZurvanEngine::start(server_cfg, server_tracker, true)
        .await
        .unwrap();

    // 3. Zurvan VLESS Client (MixedInbound -> VlessOutbound)
    let socks_port = pick_free_port();
    let client_toml = format!(
        r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "vless-out"
type = "vless"
server = "127.0.0.1"
server_port = {vless_port}
uuid = "550e8400-e29b-41d4-a716-446655440000"

[route]
final = "vless-out"
"#
    );
    let client_cfg = load_from_str(&client_toml, Some(ConfigFormat::Toml)).unwrap();
    let client_tracker = ConnectionTracker::new(TrackerConfig::default());
    let client_engine = ZurvanEngine::start(client_cfg, client_tracker, true)
        .await
        .unwrap();

    // Give spawned accept loops a brief moment to bind
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 4. Perform real SOCKS5 CONNECT to `echo_addr` through Zurvan Client -> Zurvan Server!
    let mut s = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    // Greeting: SOCKS5, 1 method, No-Auth (0x00)
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut rep = [0_u8; 2];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [0x05, 0x00]);

    // CONNECT to 127.0.0.1:<echo_port>
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut conn_rep = [0_u8; 10];
    s.read_exact(&mut conn_rep).await.unwrap();
    assert_eq!(conn_rep[1], 0x00, "SOCKS5 CONNECT must succeed");

    // 5. Exchange payload end-to-end!
    s.write_all(b"zurvan-vless-e2e-ok").await.unwrap();
    let mut got = [0_u8; 19];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"zurvan-vless-e2e-ok");

    drop(s);
    echo_task.await.unwrap();
    let _ = client_engine.shutdown(Duration::from_millis(200)).await;
    let _ = server_engine.shutdown(Duration::from_millis(200)).await;
}
