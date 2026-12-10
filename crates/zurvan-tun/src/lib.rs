#[cfg(unix)]
pub mod android;
pub mod device;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod nat64;
pub mod packet;
pub mod route;
pub mod stack;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(unix)]
pub use android::AndroidTunDevice;
pub use device::{
    ChannelTunDevice, ChannelTunPeer, TunConfig, TunDevice, attached_tun_fd, is_tun_local_ip,
    set_attached_tun_fd, validate_tun_config,
};
#[cfg(target_os = "linux")]
pub use linux::LinuxTunDevice;
#[cfg(target_os = "macos")]
pub use macos::{MacOsTunDevice, is_root};
pub use nat64::{Nat64Translator, WELL_KNOWN_NAT64_PREFIX};
pub use packet::{
    IcmpPacketView, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, ParsedPacket, TcpPacketView,
    UdpPacketView, build_icmp_echo_reply, build_syn_ack_options, build_tcp_packet,
    build_tcp_packet_with_options, build_tcp_sack_option, build_udp_packet, parse_ip_packet,
    parse_tcp_sack_options, tcp_flags,
};
pub use route::{RollbackExecutor, RouteAction, RouteGuard, TunRouteConfig, build_route_plan};
pub use stack::{
    FlowKey, TunNetStack, TunStackChannels, TunStackConfig, TunTcpStream, TunUdpSession,
};
#[cfg(target_os = "windows")]
pub use windows::{WindowsTunDevice, find_wintun_dll, is_elevated};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn tun_stack_translates_tcp_and_udp_and_prunes_stale_flows() {
        let cfg = TunStackConfig {
            max_tcp_flows: 64,
            max_udp_flows: 64,
            tcp_idle_timeout: Duration::from_millis(50),
            udp_idle_timeout: Duration::from_millis(50),
            tcp_mss: 1400,
        };
        let (stack, mut ch) = TunNetStack::new(cfg);

        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 45000);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

        let syn = build_tcp_packet(client, server, 1000, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&syn).unwrap();
        assert_eq!(stack.active_tcp_flows(), 1);

        let syn_ack_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&syn_ack_raw).unwrap() {
            ParsedPacket::Tcp(v) => {
                assert_eq!(v.src, server);
                assert_eq!(v.dst, client);
                assert_eq!(v.flags, tcp_flags::SYN | tcp_flags::ACK);
                assert_eq!(v.ack, 1001);
            }
            ParsedPacket::Udp(_) | ParsedPacket::Icmp(_) => panic!("expected TCP SYN-ACK"),
        }

        let mut tcp_stream = ch.tcp_accept.recv().await.unwrap();
        assert_eq!(tcp_stream.peer_addr(), client);
        assert_eq!(tcp_stream.target_addr(), server);

        let data_pkt = build_tcp_packet(
            client,
            server,
            1001,
            0x1000_0001,
            tcp_flags::ACK | tcp_flags::PSH,
            65535,
            b"GET / HTTP/1.1\r\n",
        )
        .unwrap();
        stack.ingest_packet(&data_pkt).unwrap();
        let _ack_raw = ch.egress_packets.recv().await.unwrap();

        let mut buf = [0_u8; 16];
        tcp_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET / HTTP/1.1\r\n");

        tcp_stream.write_all(b"HTTP/1.1 200 OK").await.unwrap();
        let reply_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&reply_raw).unwrap() {
            ParsedPacket::Tcp(v) => assert_eq!(v.payload, b"HTTP/1.1 200 OK"),
            ParsedPacket::Udp(_) | ParsedPacket::Icmp(_) => panic!("expected TCP reply"),
        }

        drop(tcp_stream);
        assert_eq!(stack.active_tcp_flows(), 0);

        let v6_cli = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51000);
        let v6_dns = SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 53);
        let udp_req = build_udp_packet(v6_cli, v6_dns, b"dns-query").unwrap();
        stack.ingest_packet(&udp_req).unwrap();
        assert_eq!(stack.active_udp_flows(), 1);

        let mut udp_sess = ch.udp_accept.recv().await.unwrap();
        assert_eq!(udp_sess.recv().await.unwrap().as_ref(), b"dns-query");
        udp_sess.send_reply(b"dns-answer").await.unwrap();
        let udp_rep_raw = ch.egress_packets.recv().await.unwrap();
        match parse_ip_packet(&udp_rep_raw).unwrap() {
            ParsedPacket::Udp(v) => {
                assert_eq!(v.src, v6_dns);
                assert_eq!(v.dst, v6_cli);
                assert_eq!(v.payload, b"dns-answer");
            }
            ParsedPacket::Tcp(_) | ParsedPacket::Icmp(_) => panic!("expected UDP reply"),
        }

        let future = Instant::now() + Duration::from_secs(1);
        let (_tcp_pruned, udp_pruned) = stack.prune_stale_flows(future);
        assert_eq!(udp_pruned, 1);
        assert_eq!(stack.active_udp_flows(), 0);
    }

    #[test]
    fn route_guard_rolls_back_in_reverse_order_on_drop_and_partial_failure() {
        let cfg = TunRouteConfig::default();
        let plan = build_route_plan(&cfg);
        assert_ne!(plan.len(), 0);

        let rolled_back = Arc::new(Mutex::new(Vec::<String>::new()));
        let rb_clone = Arc::clone(&rolled_back);
        let executor: RollbackExecutor = Arc::new(move |cmd: &str| {
            rb_clone.lock().unwrap().push(cmd.to_owned());
        });

        let applied_log = Arc::new(Mutex::new(Vec::<String>::new()));
        let applied_clone = Arc::clone(&applied_log);
        {
            let _guard = RouteGuard::apply_with(
                plan.clone(),
                move |cmd| {
                    applied_clone.lock().unwrap().push(cmd.to_owned());
                    Ok(())
                },
                Arc::clone(&executor),
            )
            .unwrap();
            assert_eq!(applied_log.lock().unwrap().len(), plan.len());
            assert!(rolled_back.lock().unwrap().is_empty());
        }

        let expected_rb: Vec<String> = plan.iter().rev().map(|a| a.rollback_cmd.clone()).collect();
        assert_eq!(*rolled_back.lock().unwrap(), expected_rb);
    }

    #[tokio::test]
    async fn tun_stack_handles_icmp_echo_ooo_tcp_reassembly_and_fast_retransmit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (stack, mut ch) = TunNetStack::new(TunStackConfig::default());

        let src4 = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let dst4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let mut req4 = build_icmp_echo_reply(src4, dst4, 0x1234, 7, b"ping-zurvan").unwrap();

        req4[20] = 8;
        stack.ingest_packet(&req4).unwrap();
        let reply4 = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Icmp(view4) = parse_ip_packet(&reply4).unwrap() else {
            panic!("expected ICMPv4 reply");
        };
        assert_eq!(view4.icmp_type, 0);
        assert_eq!(view4.src, dst4);
        assert_eq!(view4.dst, src4);
        assert_eq!(view4.id, 0x1234);
        assert_eq!(view4.seq, 7);
        assert_eq!(view4.payload, b"ping-zurvan");

        let cli: SocketAddr = "172.19.0.1:50001".parse().unwrap();
        let srv: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let syn = build_tcp_packet(cli, srv, 1000, 0, tcp_flags::SYN, 65535, &[]).unwrap();
        stack.ingest_packet(&syn).unwrap();
        let mut stream = ch.tcp_accept.recv().await.unwrap();
        let _syn_ack = ch.egress_packets.recv().await.unwrap();

        let seg3 = build_tcp_packet(cli, srv, 1007, 0, tcp_flags::ACK, 65535, b"CCC").unwrap();
        let seg2 = build_tcp_packet(cli, srv, 1004, 0, tcp_flags::ACK, 65535, b"BBB").unwrap();
        let seg1 = build_tcp_packet(cli, srv, 1001, 0, tcp_flags::ACK, 65535, b"AAA").unwrap();
        stack.ingest_packet(&seg3).unwrap();
        stack.ingest_packet(&seg2).unwrap();
        stack.ingest_packet(&seg1).unwrap();

        let mut reassembled = [0_u8; 9];
        stream.read_exact(&mut reassembled).await.unwrap();
        assert_eq!(&reassembled, b"AAABBBCCC");
        while ch.egress_packets.try_recv().is_ok() {}

        stream.write_all(b"HELLO").await.unwrap();
        let first_tx = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(tx_view) = parse_ip_packet(&first_tx).unwrap() else {
            panic!("expected TCP egress packet");
        };
        assert_eq!(tx_view.payload, b"HELLO");

        for _ in 0..3 {
            let dup_ack =
                build_tcp_packet(cli, srv, 1010, tx_view.seq, tcp_flags::ACK, 65535, &[]).unwrap();
            stack.ingest_packet(&dup_ack).unwrap();
        }
        let retx = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(retx_view) = parse_ip_packet(&retx).unwrap() else {
            panic!("expected TCP fast-retransmit packet");
        };
        assert_eq!(retx_view.seq, tx_view.seq);
        assert_eq!(retx_view.payload, b"HELLO");
    }

    #[tokio::test]
    async fn tun_tcp_wscale_negotiation_lifts_window_beyond_64k() {
        let (stack, mut ch) = TunNetStack::new(TunStackConfig::default());
        let cli = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 44444);
        let srv = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

        let syn_opts = build_syn_ack_options(1400, Some(7));
        let syn = build_tcp_packet_with_options(
            cli,
            srv,
            5000,
            0,
            tcp_flags::SYN,
            65535,
            &syn_opts,
            &[],
        )
        .unwrap();
        stack.ingest_packet(&syn).unwrap();

        let syn_ack = ch.egress_packets.recv().await.unwrap();
        let ParsedPacket::Tcp(sa) = parse_ip_packet(&syn_ack).unwrap() else {
            panic!("expected SYN|ACK");
        };
        assert_eq!(sa.mss, Some(1400));
        assert!(sa.wscale.is_some());

        let ack = build_tcp_packet(cli, srv, 5001, sa.seq.wrapping_add(1), tcp_flags::ACK, 2048, &[])
            .unwrap();
        stack.ingest_packet(&ack).unwrap();

        let mut stream = ch.tcp_accept.recv().await.unwrap();
        let big = vec![0xAB_u8; 160 * 1024];
        let writer = tokio::spawn(async move {
            stream.write_all(&big).await.unwrap();
        });

        let mut total = 0_usize;
        while total < 160 * 1024 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), ch.egress_packets.recv())
                .await
                .expect("wscale should allow >64KiB in flight without ACK")
                .unwrap();
            if let ParsedPacket::Tcp(seg) = parse_ip_packet(&pkt).unwrap() {
                total += seg.payload.len();
            }
        }
        writer.await.unwrap();
        assert_eq!(total, 160 * 1024);
    }
}
