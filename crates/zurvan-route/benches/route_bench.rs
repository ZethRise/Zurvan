#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use ipnet::{IpNet, Ipv4Net};
use zurvan_common::Network;
use zurvan_route::sniff::quic::build_test_quic_v1_initial_packet;
use zurvan_route::{
    MmapRuleSet, RouteContext, Router, RuleSetCompiler, RuleSpec, compile_to_zrs_file, sniff_tcp,
    sniff_udp,
};

fn build_sample_tls_client_hello() -> (Vec<u8>, Vec<u8>) {
    let sni = b"www.example.com";
    let alpn = b"h2";
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000_u16.to_be_bytes());
    exts.extend_from_slice(&((5 + sni.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    exts.extend_from_slice(&0x0010_u16.to_be_bytes());
    exts.extend_from_slice(&((3 + alpn.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((1 + alpn.len()) as u16).to_be_bytes());
    exts.push(alpn.len() as u8);
    exts.extend_from_slice(alpn);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22; 32]);
    body.push(0x00);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, (body.len() & 0xFF) as u8];
    hs.extend_from_slice(&body);

    let mut rec = vec![
        0x16,
        0x03,
        0x01,
        (hs.len() >> 8) as u8,
        (hs.len() & 0xFF) as u8,
    ];
    rec.extend_from_slice(&hs);
    (hs, rec)
}

fn bench_sniffer(c: &mut Criterion) {
    let (hs, tls_record) = build_sample_tls_client_hello();
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let quic_pkt = build_test_quic_v1_initial_packet(&dcid, &hs).unwrap();

    let mut group = c.benchmark_group("sniffer");
    group.bench_function("tls_client_hello_sni", |b| {
        b.iter(|| std::hint::black_box(sniff_tcp(std::hint::black_box(&tls_record))));
    });
    group.bench_function("quic_v1_initial_sni", |b| {
        b.iter(|| std::hint::black_box(sniff_udp(std::hint::black_box(&quic_pkt))));
    });
    group.finish();
}

fn bench_zrs_and_router(c: &mut Criterion) {
    let mut compiler = RuleSetCompiler::new();
    // 50,000 non-adjacent /24 IPv4 CIDRs + 50,000 suffix domains
    for i in 0..50_000_u32 {
        let a = 11 + ((i >> 14) & 0x3F) as u8;
        let b = ((i >> 6) & 0xFF) as u8;
        let c_oct = ((i & 0x3F) * 2) as u8;
        compiler.add_cidr(IpNet::V4(Ipv4Net::new_assert(
            Ipv4Addr::new(a, b, c_oct, 0),
            24,
        )));
        compiler.add_suffix_domain(&format!("site{i}.geo.example"));
    }
    let data = compiler.finish();
    let file = tempfile::Builder::new().suffix(".zrs").tempfile().unwrap();
    compile_to_zrs_file(&data, file.path()).unwrap();
    let rs = Arc::new(MmapRuleSet::open(file.path()).unwrap());

    let router = Router::new(
        vec![RuleSpec {
            name: Some("geo-zrs".to_owned()),
            outbound: "direct".to_owned(),
            rule_sets: vec![Arc::clone(&rs)],
            ..RuleSpec::default()
        }],
        "proxy",
    )
    .unwrap();

    let hit_ctx = RouteContext {
        inbound_tag: "mixed",
        network: Network::Tcp,
        protocol: Some("tls"),
        domain: Some("www.site25000.geo.example"),
        dest_ip: Some(IpAddr::V4(Ipv4Addr::new(12, 100, 40, 1))),
        dest_port: 443,
        user_id: None,
        process_name: None,
        process_uid: None,
        ..RouteContext::default()
    };

    let mut group = c.benchmark_group("routing");
    group.bench_function("zrs_50k_ip_lookup", |b| {
        let ip = IpAddr::V4(Ipv4Addr::new(12, 100, 40, 1));
        b.iter(|| std::hint::black_box(rs.matches_ip(std::hint::black_box(ip))));
    });
    group.bench_function("zrs_50k_domain_lookup", |b| {
        b.iter(|| {
            std::hint::black_box(
                rs.matches_domain(std::hint::black_box("www.site25000.geo.example")),
            )
        });
    });
    group.bench_function("router_zrs_50k_lookup", |b| {
        b.iter(|| std::hint::black_box(router.route(std::hint::black_box(&hit_ctx))));
    });
    group.finish();
}

criterion_group!(benches, bench_sniffer, bench_zrs_and_router);
criterion_main!(benches);
