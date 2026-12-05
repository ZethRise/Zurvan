//! Tier 3 protocol & transport integration tests:
//! 1. VMess AEAD (`vmess://` URI parsing, KDF/AuthID/Header sealing, `VmessOutbound` construction).
//! 2. Live SOCKS5 Outbound (with RFC 1929 auth) -> Zurvan `Socks5Inbound` -> TCP echo.
//! 3. Live HTTP CONNECT Outbound (with Basic auth) -> Zurvan `HttpInbound` -> TCP echo.
//! 4. Live Tunnel Inbound (`dokodemo-door`) -> `ZurvanEngine` -> TCP echo.
//! 5. Live WireGuard / AmneziaWG Outbound UDP junk + obfuscated Handshake Initiation.
//! 6. Live `MuxOutbound` multiplexing multiple concurrent logical streams over one carrier.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, ConnectionTracker, Network, Outbound, Result,
    SessionMeta, TrackerConfig, ZurvanError,
};
use zurvan_config::{ConfigFormat, load_from_str, parse_share_uri};
use zurvan_core::{MuxOutbound, ZurvanEngine};
use zurvan_crypto::SecretKey;
use zurvan_proto::{
    AmneziaWgConfig, HttpOutbound, HttpOutboundConfig, Socks5Outbound, Socks5OutboundConfig,
    VlessSecurity, VlessTransport, VmessOutbound, VmessOutboundConfig, VmessSecurity,
    WireGuardOutbound, WireGuardOutboundConfig, WireGuardPeerConfig, seal_vmess_aead_request,
    vmess_cmd_key, vmess_kdf,
};
use zurvan_transport::{MuxConfig, MuxSession};

#[test]
fn vmess_uri_parsing_and_aead_header_sealing() {
    let payload = serde_json::json!({
        "v": "2",
        "ps": "VMess-DE",
        "add": "vmess.example.com",
        "port": "443",
        "id": "005eb207-839f-4e13-95ea-274ccb863d24",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "path": "/vmess-ws",
        "host": "cdn.example.com",
        "tls": "tls",
        "sni": "cdn.example.com"
    });
    let uri = format!("vmess://{}", STANDARD.encode(payload.to_string()));
    let ob = parse_share_uri(&uri).unwrap();
    assert_eq!(ob.tag, "VMess-DE");

    let uuid_bytes = *uuid::Uuid::parse_str("005eb207-839f-4e13-95ea-274ccb863d24")
        .unwrap()
        .as_bytes();
    let cmd_key = vmess_cmd_key(&uuid_bytes);
    let k1 = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let k2 = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    assert_eq!(k1, k2);

    let sealed = seal_vmess_aead_request(
        &cmd_key,
        &[1_u8; 16],
        &[2_u8; 16],
        0x42,
        VmessSecurity::Aes128Gcm,
        &Address::from_domain("example.com", 443),
    )
    .unwrap();
    // 16 (AuthID) + 18 (enc_len) + 8 (nonce) + enc_header (>= 60 bytes)
    assert!(sealed.len() > 80);

    let vmess_ob = VmessOutbound::new(VmessOutboundConfig {
        tag: "vmess-de".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: 10086,
        uuid: uuid_bytes,
        cipher: VmessSecurity::ChaCha20Poly1305,
        security: VlessSecurity::None,
        transport: VlessTransport::Raw,
        connect_timeout: Duration::from_secs(3),
    })
    .unwrap();
    assert_eq!(vmess_ob.tag(), "vmess-de");
}

#[tokio::test]
async fn live_socks5_http_outbounds_and_tunnel_inbound_e2e() {
    // 1. Live TCP echo server
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Reserve 3 local ports for Socks5Inbound, HttpInbound, and TunnelInbound
    let free_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let socks_port = free_port();
    let http_port = free_port();
    let tunnel_port = free_port();

    let cfg_toml = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}
users = [{{ username = "alice", password = "secret" }}]

[[inbounds]]
tag = "http-in"
type = "http"
listen = "127.0.0.1"
listen_port = {http_port}
users = [{{ username = "bob", password = "hunter2" }}]

[[inbounds]]
tag = "tunnel-in"
type = "tunnel"
listen = "127.0.0.1"
listen_port = {tunnel_port}
target_host = "127.0.0.1"
target_port = {}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#,
        echo_addr.port()
    );
    let cfg = load_from_str(&cfg_toml, Some(ConfigFormat::Toml)).unwrap();
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Address::from_socket_addr(echo_addr),
        "test",
    );

    // A. Live Socks5Outbound (with auth) -> Socks5Inbound -> Echo
    let s5 = Socks5Outbound::new(Socks5OutboundConfig {
        tag: "s5-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: socks_port,
        username: Some("alice".to_owned()),
        password: Some("secret".to_owned()),
        connect_timeout: Duration::from_secs(3),
    });
    let mut s5_stream = s5.dial_tcp(&meta).await.unwrap();
    s5_stream.write_all(b"via-socks5-out").await.unwrap();
    let mut s5_reply = [0_u8; 14];
    s5_stream.read_exact(&mut s5_reply).await.unwrap();
    assert_eq!(&s5_reply, b"via-socks5-out");

    // B. Live HttpOutbound (with Basic auth) -> HttpInbound -> Echo
    let http_ob = HttpOutbound::new(HttpOutboundConfig {
        tag: "http-out".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: http_port,
        username: Some("bob".to_owned()),
        password: Some("hunter2".to_owned()),
        tls: false,
        connect_timeout: Duration::from_secs(3),
    });
    let mut http_stream = http_ob.dial_tcp(&meta).await.unwrap();
    http_stream.write_all(b"via-http-out").await.unwrap();
    let mut http_reply = [0_u8; 12];
    http_stream.read_exact(&mut http_reply).await.unwrap();
    assert_eq!(&http_reply, b"via-http-out");

    // C. Live TunnelInbound (dokodemo-door) -> Echo
    let mut tun_cli = TcpStream::connect(format!("127.0.0.1:{tunnel_port}"))
        .await
        .unwrap();
    tun_cli.write_all(b"via-tunnel-in").await.unwrap();
    let mut tun_reply = [0_u8; 13];
    tun_cli.read_exact(&mut tun_reply).await.unwrap();
    assert_eq!(&tun_reply, b"via-tunnel-in");

    let _ = engine.shutdown(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn wireguard_amnezia_outbound_sends_junk_and_obfuscated_handshake() {
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = udp_peer.local_addr().unwrap();

    let wg = WireGuardOutbound::new(WireGuardOutboundConfig {
        tag: "wg-awg".to_owned(),
        server: "127.0.0.1".to_owned(),
        server_port: peer_addr.port(),
        peer: WireGuardPeerConfig {
            private_key: SecretKey::new([7_u8; 32]),
            peer_public_key: [9_u8; 32],
            preshared_key: None,
            reserved: [1, 2, 3],
            mtu: 1420,
            keepalive_secs: 25,
            amnezia: Some(AmneziaWgConfig {
                jc: 2,
                jmin: 20,
                jmax: 40,
                s1: 12,
                s2: 8,
                h1: 1001,
                h2: 1002,
                h3: 1003,
                h4: 1004,
            }),
        },
        local_addresses: vec!["10.66.0.2/32".to_owned()],
        connect_timeout: Duration::from_secs(2),
    })
    .unwrap();

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    wg.send_handshake_init(&cli_sock, peer_addr).await.unwrap();

    let mut buf = [0_u8; 512];
    // 2 junk packets + 1 S1-prefixed 148-byte handshake init (160 bytes)
    let mut lengths = Vec::new();
    for _ in 0..3 {
        let (n, _) = udp_peer.recv_from(&mut buf).await.unwrap();
        lengths.push(n);
    }
    assert_eq!(lengths[2], 148 + 12);
}

struct LoopbackMuxCarrier {
    server_addr: SocketAddr,
}

impl Outbound for LoopbackMuxCarrier {
    #[allow(clippy::unnecessary_literal_bound)]
    fn tag(&self) -> &str {
        "mux-carrier"
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let s = TcpStream::connect(self.server_addr)
                .await
                .map_err(ZurvanError::Io)?;
            Ok(Box::new(s) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async { Err(ZurvanError::Other("unused".into())) })
    }
}

#[tokio::test]
async fn mux_outbound_pools_multiple_streams_over_single_carrier() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let srv_cancel = tokio_util::sync::CancellationToken::new();
        let sess = MuxSession::new(sock, false, MuxConfig::default(), &srv_cancel);
        for _ in 0..2 {
            let mut stream = sess.accept_stream().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0_u8; 16];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    });

    let mux = MuxOutbound::new(
        "mux-out",
        Arc::new(LoopbackMuxCarrier {
            server_addr: srv_addr,
        }),
        MuxConfig::default(),
    );
    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Address::from_domain("example.com", 443),
        "test",
    );

    let mut s1 = mux.dial_tcp(&meta).await.unwrap();
    let mut s2 = mux.dial_tcp(&meta).await.unwrap();
    s1.write_all(b"stream-1").await.unwrap();
    s2.write_all(b"stream-2").await.unwrap();

    let mut b1 = [0_u8; 8];
    let mut b2 = [0_u8; 8];
    s1.read_exact(&mut b1).await.unwrap();
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b1, b"stream-1");
    assert_eq!(&b2, b"stream-2");

    let _ = srv_task.await;
}
