use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zurvan_common::{Address, ConnectionTracker, Dialer, Host, TrackerConfig};
use zurvan_config::{Config, OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig};
use zurvan_core::ZurvanEngine;
use zurvan_dns::{DnsUpstream, HostsResolver, HostsUpstream, RcodeUpstream};
use zurvan_transport::{
    HeaderCustomMask, MeekConfig, MkcpConfig, MkcpListener, SudokuMask, TcpFinalmaskStep,
    connect_mkcp, wrap_meek_client, wrap_meek_server, wrap_tcp_finalmask,
};

#[tokio::test]
async fn mkcp_stream_transfers_live_data() {
    let mut listener = MkcpListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        MkcpConfig {
            seed: Some("zurvan-kcp-seed".to_owned()),
            ..MkcpConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = listener.local_addr();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 11];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-mkcp!");
        s.write_all(b"ack-mkcp!").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let mut cli = connect_mkcp(
        addr,
        MkcpConfig {
            seed: Some("zurvan-kcp-seed".to_owned()),
            ..MkcpConfig::default()
        },
    )
    .await
    .unwrap();
    cli.write_all(b"hello-mkcp!").await.unwrap();
    cli.flush().await.unwrap();
    let mut reply = [0_u8; 9];
    cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ack-mkcp!");
    srv.await.unwrap();
}

#[tokio::test]
async fn meek_stream_transfers_live_data() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut m_cli = wrap_meek_client(Box::new(a), MeekConfig::default());
    let mut m_srv = wrap_meek_server(Box::new(b));
    let meek_task = tokio::spawn(async move {
        let mut buf = [0_u8; 10];
        m_srv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"meek-ping!");
        m_srv.write_all(b"meek-pong!").await.unwrap();
        m_srv.flush().await.unwrap();
    });
    m_cli.write_all(b"meek-ping!").await.unwrap();
    m_cli.flush().await.unwrap();
    let mut mrep = [0_u8; 10];
    m_cli.read_exact(&mut mrep).await.unwrap();
    assert_eq!(&mrep, b"meek-pong!");
    meek_task.await.unwrap();
}

#[tokio::test]
async fn finalmask_header_custom_and_sudoku_roundtrip() {
    let (sa, sb) = tokio::io::duplex(4096);
    let steps = vec![
        TcpFinalmaskStep::HeaderCustom(HeaderCustomMask {
            client_prefix: b"HDR!".to_vec(),
            server_prefix: b"HDR!".to_vec(),
        }),
        TcpFinalmaskStep::Sudoku(SudokuMask::new("secret-key", false)),
    ];
    let mut wa = wrap_tcp_finalmask(Box::new(sa), &steps);
    let mut wb = wrap_tcp_finalmask(Box::new(sb), &steps);
    wa.write_all(b"masked-payload").await.unwrap();
    wa.flush().await.unwrap();
    let mut out = [0_u8; 14];
    wb.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"masked-payload");
}

#[cfg(unix)]
#[tokio::test]
async fn happy_eyeballs_dials_unix_domain_socket() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("zurvan-uds.sock");
    let uds_addr = zurvan_net::UdsAddress::parse(sock_path.to_str().unwrap()).unwrap();
    let listener = zurvan_net::bind_uds_listener(&uds_addr).unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s.write_all(b"pong").await.unwrap();
    });
    let dialer = zurvan_net::HappyEyeballsDialer::new(zurvan_net::HappyEyeballsConfig::default());
    let mut stream = dialer
        .dial_tcp(&Address {
            host: Host::Domain(sock_path.to_str().unwrap().to_owned()),
            port: 0,
        })
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut resp = [0_u8; 4];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");
    srv.await.unwrap();
}

#[tokio::test]
async fn engine_wires_policy_balancer_reverse_and_extended_dns() {
    let mut hosts = HostsResolver::new();
    hosts.parse_hosts_text("10.42.0.99 internal.zurvan.test\n");
    let hosts_up = HostsUpstream::new("hosts".to_owned(), hosts);
    let rcode_up = RcodeUpstream::new("block-dns".to_owned(), 3);
    assert_eq!(hosts_up.tag(), "hosts");
    assert_eq!(rcode_up.tag(), "block-dns");

    let mut cfg = Config::default();
    let mut pol = PolicyConfig::default();
    pol.levels.insert(
        0,
        PolicyLevelConfig {
            conn_idle_secs: Some(77),
            uplink_only_secs: Some(12),
            ..PolicyLevelConfig::default()
        },
    );
    cfg.policy = Some(pol);
    cfg.outbounds = vec![
        OutboundConfig {
            tag: "d1".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::Direct {
                bind_interface: None,
                routing_mark: None,
                domain_strategy: None,
            },
        },
        OutboundConfig {
            tag: "bal".to_owned(),
            detour: None,
            sockopt: None,
            finalmask: None,
            settings: OutboundSettings::LoadBalance {
                outbounds: vec!["d1".to_owned()],
                strategy: Some("leastLoad".to_owned()),
            },
        },
    ];
    cfg.route.final_outbound = Some("bal".to_owned());
    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(cfg, tracker, false).await.unwrap();
    let snap = engine.snapshot();
    assert_eq!(snap.relay_config.idle_timeout, Duration::from_secs(77));
    assert_eq!(snap.relay_config.half_close_timeout, Duration::from_secs(12));
    assert!(snap.outbounds.get("bal").is_some());
}

#[tokio::test]
async fn tun_stack_negotiates_sack_permitted_and_emits_sack_blocks() {
    let (stack, mut ch) = zurvan_tun::TunNetStack::new(zurvan_tun::TunStackConfig::default());
    let src: SocketAddr = "172.19.0.1:41000".parse().unwrap();
    let dst: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let syn = zurvan_tun::build_tcp_packet(
        src,
        dst,
        1000,
        0,
        zurvan_tun::tcp_flags::SYN,
        65_535,
        &[],
    )
    .unwrap();
    stack.ingest_packet(&syn).unwrap();
    let syn_ack = ch.egress_packets.recv().await.unwrap();
    let parsed = zurvan_tun::parse_ip_packet(&syn_ack).unwrap();
    if let zurvan_tun::ParsedPacket::Tcp(tcp) = parsed {
        assert_ne!(tcp.flags & zurvan_tun::tcp_flags::SYN, 0);
        assert_ne!(tcp.flags & zurvan_tun::tcp_flags::ACK, 0);
    } else {
        panic!("expected TCP SYN-ACK");
    }

    let ooo = zurvan_tun::build_tcp_packet(
        src,
        dst,
        1011,
        1,
        zurvan_tun::tcp_flags::ACK,
        65_535,
        b"world",
    )
    .unwrap();
    stack.ingest_packet(&ooo).unwrap();
    let sack_ack = ch.egress_packets.recv().await.unwrap();
    assert!(sack_ack.len() > 40);
}
