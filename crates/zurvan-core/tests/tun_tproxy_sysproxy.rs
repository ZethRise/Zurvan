//! Integration tests for System Proxy RAII lifecycle, TPROXY nftables/ip-rule guard,
//! and end-to-end TUN L3->L4 TCP tunneling through `run_tun_device_loop`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxFuture, BoxedPacketConn, BoxedStream, Result, SessionMeta, ZurvanError};
use zurvan_core::{
    SysProxyCommand, SysProxyExecutor, SystemProxyBackend, SystemProxyConfig, SystemProxyGuard,
    run_tun_device_loop,
};
use zurvan_net::{
    TproxyConfig, TproxyGuard, TproxyRollbackExecutor, generate_nftables_ruleset,
    generate_tproxy_ip_rules,
};
use zurvan_proto::SessionHandler;
use zurvan_tun::{
    ChannelTunDevice, ParsedPacket, TunStackConfig, build_tcp_packet, parse_ip_packet, tcp_flags,
};

#[test]
fn system_proxy_guard_applies_and_restores_gnome_and_kde() {
    let cfg = SystemProxyConfig::local_mixed("127.0.0.1", 1080);

    for backend in [
        SystemProxyBackend::Gnome,
        SystemProxyBackend::Kde { plasma6: true },
        SystemProxyBackend::MacOs,
    ] {
        let log: Arc<Mutex<Vec<SysProxyCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let log_ref = Arc::clone(&log);
        let exec: SysProxyExecutor = Arc::new(move |cmd: &SysProxyCommand| {
            log_ref.lock().unwrap().push(cmd.clone());
            Ok(())
        });

        {
            let guard = SystemProxyGuard::enable_with(backend, &cfg, exec).unwrap();
            assert_eq!(guard.backend(), backend);
            assert!(!log.lock().unwrap().is_empty());
        }

        // Guard dropped -> restore command(s) appended at the end.
        let cmds = log.lock().unwrap();
        let last = cmds.last().unwrap();
        match backend {
            SystemProxyBackend::Gnome => {
                assert_eq!(last.program, "gsettings");
                assert!(last.args.contains(&"none".to_owned()));
            }
            SystemProxyBackend::Kde { .. } => {
                assert_eq!(last.program, "kwriteconfig6");
                assert!(last.args.contains(&"0".to_owned()));
            }
            SystemProxyBackend::MacOs => {
                assert_eq!(last.program, "networksetup");
                assert!(last.args.contains(&"off".to_owned()));
            }
            SystemProxyBackend::Windows | SystemProxyBackend::Unsupported => unreachable!(),
        }
    }
}

#[test]
fn tproxy_guard_generates_output_chain_and_tears_down_on_drop() {
    let cfg = TproxyConfig {
        tproxy_port: 12345,
        ..TproxyConfig::default()
    };
    let nft = generate_nftables_ruleset(&cfg);
    assert!(nft.contains("chain prerouting"));
    assert!(nft.contains("chain output"));
    assert!(nft.contains("tproxy to :12345"));
    assert!(nft.contains("meta mark 0xff return"));

    let (apply_ip, teardown_ip) = generate_tproxy_ip_rules(&cfg);
    let applied = Arc::new(Mutex::new(Vec::<String>::new()));
    let torn_down = Arc::new(Mutex::new(Vec::<String>::new()));

    let a_ref = Arc::clone(&applied);
    let td_ref = Arc::clone(&torn_down);
    let rollback: TproxyRollbackExecutor = Arc::new(move |cmd: &str| {
        td_ref.lock().unwrap().push(cmd.to_owned());
    });

    {
        let _guard = TproxyGuard::apply_with(
            &nft,
            &apply_ip,
            teardown_ip.clone(),
            |ruleset| {
                assert!(ruleset.contains("zurvan_tproxy"));
                Ok(())
            },
            move |cmd| {
                a_ref.lock().unwrap().push(cmd.to_owned());
                Ok(())
            },
            rollback,
        )
        .unwrap();
        assert_eq!(applied.lock().unwrap().len(), apply_ip.len());
        assert!(torn_down.lock().unwrap().is_empty());
    }

    assert_eq!(*torn_down.lock().unwrap(), teardown_ip);
}

struct DirectEchoForwarder;

impl SessionHandler for DirectEchoForwarder {
    fn handle_tcp(
        &self,
        meta: SessionMeta,
        mut inbound_stream: BoxedStream,
        _cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let target = meta.destination.to_string();
            let mut upstream = tokio::net::TcpStream::connect(&target)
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

#[tokio::test]
async fn tun_device_loop_relays_tcp_packets_to_live_upstream_echo() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = [0_u8; 64];
            if let Ok(n) = sock.read(&mut buf).await
                && n > 0
            {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let (tun_dev, mut kernel_peer) = ChannelTunDevice::pair("zurvan-test0", 1500, 64);
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();
    let handler: Arc<dyn SessionHandler> = Arc::new(DirectEchoForwarder);

    let loop_task = tokio::spawn(async move {
        run_tun_device_loop(
            "tun-test",
            Arc::new(tun_dev),
            TunStackConfig::default(),
            handler,
            loop_cancel,
        )
        .await
        .unwrap();
    });

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 54321);

    // 1. Client sends TCP SYN through TUN
    let syn = build_tcp_packet(client_addr, echo_addr, 100, 0, tcp_flags::SYN, 65535, &[]).unwrap();
    kernel_peer.tx.send(syn.freeze()).await.unwrap();

    // Expect SYN-ACK back from TUN stack
    let syn_ack = kernel_peer.rx.recv().await.unwrap();
    let server_seq = match parse_ip_packet(&syn_ack).unwrap() {
        ParsedPacket::Tcp(v) => {
            assert_eq!(v.flags, tcp_flags::SYN | tcp_flags::ACK);
            v.seq
        }
        ParsedPacket::Udp(_) | ParsedPacket::Icmp(_) => panic!("expected TCP SYN-ACK"),
    };

    // 2. Client sends PSH+ACK payload through TUN -> reaches live TCP echo server
    let payload = b"hello-over-zurvan-tun";
    let psh = build_tcp_packet(
        client_addr,
        echo_addr,
        101,
        server_seq.wrapping_add(1),
        tcp_flags::ACK | tcp_flags::PSH,
        65535,
        payload,
    )
    .unwrap();
    kernel_peer.tx.send(psh.freeze()).await.unwrap();

    // Expect ACK and echoed payload packet back from TUN stack
    let mut echoed = Vec::new();
    for _ in 0..4 {
        let pkt = kernel_peer.rx.recv().await.unwrap();
        if let ParsedPacket::Tcp(v) = parse_ip_packet(&pkt).unwrap()
            && !v.payload.is_empty()
        {
            echoed.extend_from_slice(v.payload);
            if echoed == payload {
                break;
            }
        }
    }
    assert_eq!(echoed, payload);

    cancel.cancel();
    loop_task.await.unwrap();
}
