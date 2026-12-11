#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use zurvan_common::{Result, ZurvanError};
use zurvan_config::{
    Config, DnsTunnelProtocol, OutboundConfig, OutboundSettings, parse_dnst_uri_chain,
    parse_share_uri, to_share_uri, validate_config,
};
use zurvan_crypto::{X25519Keypair, decode_hex_key, encode_hex_key, generate_noise_keypair};
use zurvan_transport::dns_tunnel::{
    DnsPacketExchange, DnsRecordType, DnsResolverEndpoint, DnsttClient, DnsttClientConfig,
    DnsttServer, DnsttServerConfig, IodineEncoding, IodineFragment, IodineReassembler,
    MasterDnsConfig, MasterDnsEncryption, MasterDnsServer, MasterDnsStream, NoizDnsConfig,
    ResolverPool, ResolverSchedule, SlipstreamClient, SlipstreamClientConfig, SlipstreamServer,
    SlipstreamServerConfig, VayDnsConfig, build_iodine_packet_roundtrip, compute_iodine_login_hash,
    fragment_ipv4_for_iodine,
};

struct MockDnsttResolver {
    server: Arc<DnsttServer>,
    drop_every: usize,
    counter: AtomicUsize,
}

impl std::fmt::Debug for MockDnsttResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockDnsttResolver").finish_non_exhaustive()
    }
}

impl DnsPacketExchange for MockDnsttResolver {
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        let q = query.to_vec();
        Box::pin(async move {
            let n = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
            if self.drop_every > 0 && n.is_multiple_of(self.drop_every) {
                return Err(ZurvanError::Timeout {
                    operation: "mock_drop",
                    duration: Duration::from_millis(5),
                });
            }
            self.server.handle_dns_query(&q).await
        })
    }
}

struct MockSlipstreamResolver {
    server: Arc<SlipstreamServer>,
}

impl std::fmt::Debug for MockSlipstreamResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockSlipstreamResolver")
            .finish_non_exhaustive()
    }
}

impl DnsPacketExchange for MockSlipstreamResolver {
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        let q = query.to_vec();
        Box::pin(async move { self.server.handle_dns_query(&q).await })
    }
}

struct MockMasterResolver {
    server: Arc<MasterDnsServer>,
    drop_every: usize,
    counter: AtomicUsize,
}

impl std::fmt::Debug for MockMasterResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockMasterResolver").finish_non_exhaustive()
    }
}

impl DnsPacketExchange for MockMasterResolver {
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        let q = query.to_vec();
        Box::pin(async move {
            let n = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
            if self.drop_every > 0 && n.is_multiple_of(self.drop_every) {
                return Err(ZurvanError::Timeout {
                    operation: "mock_master_drop",
                    duration: Duration::from_millis(5),
                });
            }
            self.server.handle_dns_query(&q).await
        })
    }
}

struct AlwaysFailResolver;

impl std::fmt::Debug for AlwaysFailResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlwaysFailResolver").finish()
    }
}

impl DnsPacketExchange for AlwaysFailResolver {
    fn exchange<'a>(
        &'a self,
        _query: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async { Err(ZurvanError::Other("simulated resolver blackout".into())) })
    }
}

#[tokio::test]
async fn dnstt_e2e_multiplexed_streams_under_packet_loss() {
    let cancel = CancellationToken::new();
    let kp = X25519Keypair::generate();
    let srv_priv = *kp.secret_key().as_bytes();
    let srv_pub = *kp.public_bytes();
    let domain = "t.dnstt.test";

    let srv = DnsttServer::new(DnsttServerConfig::new(domain, srv_priv), &cancel);
    let mock = Arc::new(MockDnsttResolver {
        server: Arc::clone(&srv),
        drop_every: 7,
        counter: AtomicUsize::new(0),
    });
    let pool = Arc::new(
        ResolverPool::new(
            vec![
                DnsResolverEndpoint::Custom {
                    label: "failing-resolver".to_owned(),
                    exchange: Arc::new(AlwaysFailResolver),
                },
                DnsResolverEndpoint::Custom {
                    label: "mock-dnstt".to_owned(),
                    exchange: mock,
                },
            ],
            ResolverSchedule::LowestRtt,
            Duration::from_secs(2),
        )
        .unwrap(),
    );

    let mut cli_cfg = DnsttClientConfig::new(domain, srv_pub);
    cli_cfg.poll_interval = Duration::from_millis(5);
    cli_cfg.kcp.interval = Duration::from_millis(5);
    cli_cfg.kcp.rto_min = Duration::from_millis(20);

    let cli = DnsttClient::connect(cli_cfg, pool, &cancel).await.unwrap();

    let srv_task = tokio::spawn(async move {
        let mut s1 = srv.accept_stream().await.unwrap();
        let mut s2 = srv.accept_stream().await.unwrap();
        let mut b1 = [0_u8; 16];
        let mut b2 = [0_u8; 16];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        s1.write_all(&b1).await.unwrap();
        s2.write_all(&b2).await.unwrap();
    });

    let mut c1 = cli.open_stream().await.unwrap();
    let mut c2 = cli.open_stream().await.unwrap();
    c1.write_all(b"dnstt-stream-001").await.unwrap();
    c2.write_all(b"dnstt-stream-002").await.unwrap();

    let mut r1 = [0_u8; 16];
    let mut r2 = [0_u8; 16];
    c1.read_exact(&mut r1).await.unwrap();
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r1, b"dnstt-stream-001");
    assert_eq!(&r2, b"dnstt-stream-002");

    srv_task.await.unwrap();
    cli.close();
    cancel.cancel();
}

#[tokio::test]
async fn vaydns_native_rr_types_and_dnstt_compat_interop() {
    let cancel = CancellationToken::new();
    let domain = "v.vay.test";

    for rr in [
        DnsRecordType::Txt,
        DnsRecordType::Cname,
        DnsRecordType::Aaaa,
    ] {
        let kp = X25519Keypair::generate();
        let mut srv_v = VayDnsConfig::new(domain, *kp.secret_key().as_bytes());
        srv_v.record_type = rr;
        srv_v.client_id_size = 2;
        srv_v.max_qname_len = 101;
        let mut scfg = srv_v.into_server_config();
        scfg.kcp.interval = Duration::from_millis(5);
        scfg.kcp.rto_min = Duration::from_millis(20);
        let srv = DnsttServer::new(scfg, &cancel);

        let pool = Arc::new(
            ResolverPool::new(
                vec![DnsResolverEndpoint::Custom {
                    label: format!("vay-{rr:?}"),
                    exchange: Arc::new(MockDnsttResolver {
                        server: Arc::clone(&srv),
                        drop_every: 0,
                        counter: AtomicUsize::new(0),
                    }),
                }],
                ResolverSchedule::LowestRtt,
                Duration::from_secs(2),
            )
            .unwrap(),
        );

        let mut cli_v = VayDnsConfig::new(domain, *kp.public_bytes());
        cli_v.record_type = rr;
        cli_v.client_id_size = 2;
        cli_v.max_qname_len = 101;
        cli_v.poll_interval = Duration::from_millis(5);
        let mut ccfg = cli_v.into_client_config();
        ccfg.kcp.interval = Duration::from_millis(5);
        ccfg.kcp.rto_min = Duration::from_millis(20);

        let cli = DnsttClient::connect(ccfg, pool, &cancel).await.unwrap();
        let srv_task = tokio::spawn(async move {
            let mut s = srv.accept_stream().await.unwrap();
            let mut buf = [0_u8; 14];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let mut c = cli.open_stream().await.unwrap();
        c.write_all(b"vaydns-rr-pass").await.unwrap();
        let mut got = [0_u8; 14];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"vaydns-rr-pass", "failed on RR {rr:?}");
        srv_task.await.unwrap();
        cli.close();
    }

    let kp = X25519Keypair::generate();
    let srv = DnsttServer::new(
        DnsttServerConfig::new(domain, *kp.secret_key().as_bytes()),
        &cancel,
    );
    let pool = Arc::new(
        ResolverPool::new(
            vec![DnsResolverEndpoint::Custom {
                label: "compat".to_owned(),
                exchange: Arc::new(MockDnsttResolver {
                    server: Arc::clone(&srv),
                    drop_every: 0,
                    counter: AtomicUsize::new(0),
                }),
            }],
            ResolverSchedule::LowestRtt,
            Duration::from_secs(2),
        )
        .unwrap(),
    );
    let mut compat = VayDnsConfig::new(domain, *kp.public_bytes());
    compat.dnstt_compat = true;
    compat.poll_interval = Duration::from_millis(5);
    let cli = DnsttClient::connect(compat.into_client_config(), pool, &cancel)
        .await
        .unwrap();
    let srv_task = tokio::spawn(async move {
        let mut s = srv.accept_stream().await.unwrap();
        let mut buf = [0_u8; 12];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });
    let mut c = cli.open_stream().await.unwrap();
    c.write_all(b"compat-works").await.unwrap();
    let mut got = [0_u8; 12];
    c.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"compat-works");
    srv_task.await.unwrap();
    cli.close();
    cancel.cancel();
}

#[tokio::test]
async fn noizdns_and_dnstt_coexist_on_single_auto_detect_server() {
    let cancel = CancellationToken::new();
    let kp = X25519Keypair::generate();
    let domain = "n.noiz.test";

    let mut scfg = NoizDnsConfig::new(domain, *kp.secret_key().as_bytes()).into_server_config();
    scfg.auto_detect_noiz = true;
    scfg.kcp.interval = Duration::from_millis(5);
    let srv = DnsttServer::new(scfg, &cancel);

    let pool = Arc::new(
        ResolverPool::new(
            vec![DnsResolverEndpoint::Custom {
                label: "noiz".to_owned(),
                exchange: Arc::new(MockDnsttResolver {
                    server: Arc::clone(&srv),
                    drop_every: 0,
                    counter: AtomicUsize::new(0),
                }),
            }],
            ResolverSchedule::LowestRtt,
            Duration::from_secs(2),
        )
        .unwrap(),
    );

    let mut noiz_cli_cfg = NoizDnsConfig::new(domain, *kp.public_bytes()).into_client_config();
    noiz_cli_cfg.poll_interval = Duration::from_millis(5);
    noiz_cli_cfg.kcp.interval = Duration::from_millis(5);
    let noiz_cli = DnsttClient::connect(noiz_cli_cfg, Arc::clone(&pool), &cancel)
        .await
        .unwrap();

    let mut dnstt_cli_cfg = DnsttClientConfig::new(domain, *kp.public_bytes());
    dnstt_cli_cfg.poll_interval = Duration::from_millis(5);
    dnstt_cli_cfg.kcp.interval = Duration::from_millis(5);
    let dnstt_cli = DnsttClient::connect(dnstt_cli_cfg, pool, &cancel)
        .await
        .unwrap();

    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut s = srv.accept_stream().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0_u8; 10];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
            });
        }
    });

    let mut c1 = noiz_cli.open_stream().await.unwrap();
    c1.write_all(b"noiz-hello").await.unwrap();
    let mut b1 = [0_u8; 10];
    c1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"noiz-hello");

    let mut c2 = dnstt_cli.open_stream().await.unwrap();
    c2.write_all(b"dnstt-echo").await.unwrap();
    let mut b2 = [0_u8; 10];
    c2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"dnstt-echo");

    srv_task.await.unwrap();
    noiz_cli.close();
    dnstt_cli.close();
    cancel.cancel();
}

#[tokio::test]
async fn slipstream_quic_over_dns_multipath_e2e() {
    let cancel = CancellationToken::new();
    let domain = "s.slip.test";
    let (cert_bytes, key_bytes) =
        zurvan_tls::generate_self_signed_pem(vec![domain.to_owned()]).unwrap();
    let cert_pem = String::from_utf8(cert_bytes).unwrap();
    let key_pem = String::from_utf8(key_bytes).unwrap();

    let srv = SlipstreamServer::new(
        SlipstreamServerConfig::new(domain, cert_pem.clone(), key_pem),
        &cancel,
    )
    .unwrap();

    let mut endpoints = Vec::new();
    for i in 0..3 {
        endpoints.push(DnsResolverEndpoint::Custom {
            label: format!("slip-resolver-{i}"),
            exchange: Arc::new(MockSlipstreamResolver {
                server: Arc::clone(&srv),
            }),
        });
    }
    let pool = Arc::new(
        ResolverPool::new(
            endpoints,
            ResolverSchedule::Multipath,
            Duration::from_secs(2),
        )
        .unwrap(),
    );

    let mut cli_cfg = SlipstreamClientConfig::new(domain);
    cli_cfg.cert_pem = Some(cert_pem);
    cli_cfg.poll_interval = Duration::from_millis(5);

    let cli = SlipstreamClient::connect(cli_cfg, pool, &cancel)
        .await
        .unwrap();

    let srv_task = tokio::spawn(async move {
        let mut s = srv.accept_stream().await.unwrap();
        let mut buf = [0_u8; 24];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let mut c = cli.open_stream().await.unwrap();
    c.write_all(b"slipstream-quic-over-dns").await.unwrap();
    let mut got = [0_u8; 24];
    c.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"slipstream-quic-over-dns");
    c.shutdown().await.unwrap();

    srv_task.await.unwrap();
    cli.close();
    cancel.cancel();
}

#[tokio::test]
async fn masterdns_e2e_ciphers_and_duplicate_loss_recovery() {
    let cancel = CancellationToken::new();
    let domain = "m.master.test";

    for enc in [
        MasterDnsEncryption::Xor,
        MasterDnsEncryption::ChaCha20Poly1305,
        MasterDnsEncryption::Aes256Gcm,
    ] {
        let mut scfg = MasterDnsConfig::new(domain, "super-secret-master-key");
        scfg.encryption = enc;
        scfg.poll_interval = Duration::from_millis(5);
        let srv = MasterDnsServer::new(scfg, &cancel);

        let pool = Arc::new(
            ResolverPool::new(
                vec![
                    DnsResolverEndpoint::Custom {
                        label: "m1".to_owned(),
                        exchange: Arc::new(MockMasterResolver {
                            server: Arc::clone(&srv),
                            drop_every: 4,
                            counter: AtomicUsize::new(0),
                        }),
                    },
                    DnsResolverEndpoint::Custom {
                        label: "m2".to_owned(),
                        exchange: Arc::new(MockMasterResolver {
                            server: Arc::clone(&srv),
                            drop_every: 5,
                            counter: AtomicUsize::new(1),
                        }),
                    },
                ],
                ResolverSchedule::Duplicate,
                Duration::from_secs(2),
            )
            .unwrap(),
        );

        let mut ccfg = MasterDnsConfig::new(domain, "super-secret-master-key");
        ccfg.encryption = enc;
        ccfg.poll_interval = Duration::from_millis(5);
        let mut cli = MasterDnsStream::connect(ccfg, pool, &cancel);

        let srv_task = tokio::spawn(async move {
            let mut s = srv.accept_stream().await.unwrap();
            let mut buf = [0_u8; 20];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s
        });

        cli.write_all(b"masterdns-arq-cipher").await.unwrap();
        let mut got = [0_u8; 20];
        cli.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"masterdns-arq-cipher", "failed on cipher {enc:?}");
        let _s = srv_task.await.unwrap();
    }
    cancel.cancel();
}

#[test]
fn iodine_login_fragmentation_and_dnst_uri_spec_and_validation() {
    let h1 = compute_iodine_login_hash("hunter2", 0x1234_5678);
    let h2 = compute_iodine_login_hash("hunter2", 0x1234_5678);
    assert_eq!(h1, h2);
    assert_ne!(h1, compute_iodine_login_hash("wrong", 0x1234_5678));

    let fake_ip: Vec<u8> = (0..300_usize).map(|i| (i % 251) as u8).collect();
    for enc in [IodineEncoding::Base32, IodineEncoding::Base64] {
        let frags = fragment_ipv4_for_iodine(7, 42, &fake_ip, 80);
        assert!(frags.len() >= 4);
        let mut reasm = IodineReassembler::default();
        let mut out = None;
        for f in frags {
            let (qbytes, extracted) = build_iodine_packet_roundtrip(
                0x55aa,
                &f,
                "i.iodine.test",
                DnsRecordType::Null,
                enc,
                b"down-ipv4",
            )
            .unwrap();
            assert!(qbytes.len() > 12);
            assert_eq!(extracted, b"down-ipv4");
            let qname = f.encode_qname("i.iodine.test", enc).unwrap();
            let dec = IodineFragment::decode_qname(&qname, "i.iodine.test", enc).unwrap();
            if let Some(full) = reasm.push(dec) {
                out = Some(full);
            }
        }
        assert_eq!(out.unwrap(), fake_ip);
    }

    let (priv_hex, pub_hex) = generate_noise_keypair();
    assert_eq!(decode_hex_key(&priv_hex).unwrap().len(), 32);
    assert_eq!(encode_hex_key(&decode_hex_key(&pub_hex).unwrap()), pub_hex);

    let dnst_ss = format!(
        "dnst://t.example.com/dnstt/shadowsocks?pubkey={pub_hex}&resolvers=1.1.1.1:53,https://8.8.8.8/dns-query&method=aes-256-gcm&password=secret#my-dnstt"
    );
    let chain = parse_dnst_uri_chain(&dnst_ss).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].tag, "my-dnstt-dns");
    assert_eq!(chain[1].tag, "my-dnstt");
    assert_eq!(chain[1].detour.as_deref(), Some("my-dnstt-dns"));

    let dnst_vay = format!(
        "dnst://v.example.com/vaydns/socks?pubkey={pub_hex}&record-type=aaaa&clientid-size=2&qname-len=101#my-vay"
    );
    let parsed_vay = parse_share_uri(&dnst_vay).unwrap();
    let re_encoded = to_share_uri(&parsed_vay).unwrap();
    assert!(re_encoded.starts_with("dnst://v.example.com/vaydns/socks?"));
    assert!(re_encoded.contains("record-type=aaaa"));
    assert!(re_encoded.contains("clientid-size=2"));
    assert!(re_encoded.contains("#my-vay"));

    let mut bad_cfg = Config::default();
    bad_cfg.outbounds.push(OutboundConfig {
        tag: "bad-dns".to_owned(),
        detour: None,
        sockopt: None,
        finalmask: None,
        settings: OutboundSettings::DnsTunnel {
            protocol: DnsTunnelProtocol::Vaydns,
            domain: "t.example.com".to_owned(),
            resolvers: vec![],
            pubkey: Some("not-a-valid-hex-key".to_owned()),
            record_type: None,
            clientid_size: Some(99),
            max_qname_len: Some(999),
            dnstt_compat: false,
            cert: None,
            alpn: None,
            sni: None,
            mkey: None,
            auth_token: None,
            encryption: None,
            schedule: None,
            backend: None,
        },
    });
    assert!(validate_config(&bad_cfg).is_err());
}

#[tokio::test]
async fn security_rejects_wrong_pubkey_and_malformed_queries() {
    let cancel = CancellationToken::new();
    let srv_kp = X25519Keypair::generate();
    let wrong_kp = X25519Keypair::generate();
    let domain = "sec.zurvan.test";

    let srv = DnsttServer::new(
        DnsttServerConfig::new(domain, *srv_kp.secret_key().as_bytes()),
        &cancel,
    );

    assert!(srv.handle_dns_query(b"").await.is_err());
    assert!(srv.handle_dns_query(&[0xff_u8; 16]).await.is_err());

    let pool = Arc::new(
        ResolverPool::new(
            vec![DnsResolverEndpoint::Custom {
                label: "sec".to_owned(),
                exchange: Arc::new(MockDnsttResolver {
                    server: Arc::clone(&srv),
                    drop_every: 0,
                    counter: AtomicUsize::new(0),
                }),
            }],
            ResolverSchedule::LowestRtt,
            Duration::from_millis(300),
        )
        .unwrap(),
    );

    let mut bad_cli_cfg = DnsttClientConfig::new(domain, *wrong_kp.public_bytes());
    bad_cli_cfg.poll_interval = Duration::from_millis(10);
    let res = tokio::time::timeout(
        Duration::from_millis(400),
        DnsttClient::connect(bad_cli_cfg, pool, &cancel),
    )
    .await;
    assert!(res.is_err() || res.unwrap().is_err());
    cancel.cancel();
}
