//! Tier 1 feature integration tests:
//! 1. Live XHTTP (`stream-one` HTTP/2) client <-> server streaming with adaptive `X-Padding`.
//! 2. Client-side TLS ClientHello Fragmentation + UDP Noise packet generation.
//! 3. Live FakeIP DNS port-53 packet synthesis + reverse IP -> domain lookup.
//! 4. Linux socket-to-process attribution (`PROCESS-NAME` / `UID`) + Router matching.

use std::net::{IpAddr, Ipv4Addr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zurvan_common::Network;
use zurvan_dns::{FakeIpPool, FakeIpPoolConfig, answer_fakeip_dns_packet};
use zurvan_route::{RouteContext, Router, RuleSpec, lookup_process_by_socket};
use zurvan_transport::{
    AdaptivePaddingProfile, FragmentedStream, TcpFragmentConfig, XhttpH2Stream, send_udp_noise,
};

#[tokio::test]
async fn xhttp_h2_stream_one_bidirectional_roundtrip() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let srv_task = tokio::spawn(async move {
        let (path, mut srv) = XhttpH2Stream::accept_one(server_io).await.unwrap();
        assert_eq!(path, "/xhttp-secret");
        let mut buf = [0_u8; 20];
        srv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-over-xhttp-h2!");
        srv.write_all(b"pong-from-xhttp").await.unwrap();
        srv.shutdown().await.unwrap();
    });

    let pad = AdaptivePaddingProfile::default();
    let mut cli = XhttpH2Stream::connect(client_io, "cdn.example.com", "/xhttp-secret", &pad)
        .await
        .unwrap();
    cli.write_all(b"hello-over-xhttp-h2!").await.unwrap();
    cli.flush().await.unwrap();

    let mut reply = [0_u8; 15];
    cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong-from-xhttp");
    cli.shutdown().await.unwrap();
    srv_task.await.unwrap();
}

#[tokio::test]
async fn tls_fragment_spec_splits_client_hello_and_udp_noise_sends_decoys() {
    let cfg = TcpFragmentConfig::parse_spec("10-20:1-2").unwrap();
    assert_eq!(cfg.min_len, 10);
    assert_eq!(cfg.max_len, 20);

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let mut frag = FragmentedStream::new(client_io, cfg);

    // Single 100-byte write must be fragmented into a small first chunk (10..=20 bytes).
    let payload = vec![0x16_u8; 100];
    let n = frag.write(&payload).await.unwrap();
    assert!(
        (10..=20).contains(&n),
        "expected fragmented write in 10..=20, got {n}"
    );

    let mut got = vec![0_u8; n];
    server_io.read_exact(&mut got).await.unwrap();
    assert_eq!(got, &payload[..n]);

    // UDP decoy noise packets
    let recv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = recv_sock.local_addr().unwrap();
    let send_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    send_udp_noise(&send_sock, target, 3, 24, 64).await.unwrap();

    let mut buf = [0_u8; 128];
    for _ in 0..3 {
        let (len, _) = recv_sock.recv_from(&mut buf).await.unwrap();
        assert!((24..=64).contains(&len));
    }
}

#[test]
fn fakeip_dns_packet_synthesizes_and_reverse_maps_domain() {
    let pool = FakeIpPool::new(FakeIpPoolConfig::default());
    // Minimal wire DNS query for `youtube.com` IN A (ID = 0x1234, RD=1, QDCOUNT=1).
    let mut raw_query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    raw_query.push(7);
    raw_query.extend_from_slice(b"youtube");
    raw_query.push(3);
    raw_query.extend_from_slice(b"com");
    raw_query.push(0);
    raw_query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let raw_reply = answer_fakeip_dns_packet(&pool, &raw_query)
        .unwrap()
        .expect("A query should produce FakeIP reply");
    assert!(raw_reply.len() > raw_query.len());

    // Look up the assigned FakeIPv4 and confirm reverse mapping returns `youtube.com`.
    let assigned = pool.assign_v4("youtube.com");
    assert!(pool.contains(IpAddr::V4(assigned)));
    assert_eq!(
        pool.lookup_domain(IpAddr::V4(assigned)).as_deref(),
        Some("youtube.com")
    );
}

#[tokio::test]
async fn process_name_attribution_and_router_matching() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });
    let client = TcpStream::connect(srv_addr).await.unwrap();
    let local_addr = client.local_addr().unwrap();
    let _accepted = accept_task.await.unwrap();

    if cfg!(target_os = "linux") {
        let info = lookup_process_by_socket(local_addr, Network::Tcp)
            .expect("should attribute live local TCP socket on Linux");
        assert_eq!(info.pid, std::process::id());
        assert_ne!(info.name, "");
        assert!(info.exe_path.is_some());

        let router = Router::new(
            vec![RuleSpec {
                outbound: "proxy-by-app".to_owned(),
                process_names: vec![info.name.clone()],
                ..RuleSpec::default()
            }],
            "direct".to_owned(),
        )
        .unwrap();
        let ctx = RouteContext {
            inbound_tag: "tun-in",
            network: Network::Tcp,
            protocol: None,
            domain: None,
            dest_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            dest_port: 443,
            user_id: None,
            process_name: Some(&info.name),
            process_uid: Some(info.uid),
            ..RouteContext::default()
        };
        let decision = router.route(&ctx);
        assert_eq!(decision.outbound.as_ref(), "proxy-by-app");
    }

    drop(client);
}
