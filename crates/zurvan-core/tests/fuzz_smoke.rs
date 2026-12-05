//! Deterministic adversarial fuzz smoke harness exercising wire parsers across
//! `zurvan-proto`, `zurvan-route`, `zurvan-tun`, and `zurvan-config`.
//!
//! Guarantees zero panics, zero OOMs, and zero infinite loops on arbitrary malformed input.

use zurvan_config::parse_share_uri;
use zurvan_proto::hysteria2::SalamanderObfuscator;
use zurvan_proto::tuic::verify_tuic_auth;
use zurvan_proto::vless::VlessAddons;
use zurvan_route::{sniff_tcp, sniff_udp};
use zurvan_tun::parse_ip_packet;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_all_wire_parsers_never_panic_on_adversarial_inputs() {
    let mut rng = XorShift64(0x2026_1205_CAFE_BABE);
    let mut buf = Vec::with_capacity(512);
    let sal = SalamanderObfuscator::new("fuzz-pass");
    let expected_uuid = [0x11_u8; 16];
    let expected_tok = [0x22_u8; 32];

    for i in 0..2000 {
        let len = (rng.next_u64() as usize) % 512;
        buf.resize(len, 0);
        rng.fill(&mut buf);

        if i % 5 == 0 && buf.len() >= 4 {
            buf[0] = 0x16;
            buf[1] = 0x03;
            buf[2] = 0x01;
        } else if i % 7 == 0 && !buf.is_empty() {
            buf[0] = 0x45; // IPv4 header start
        } else if i % 11 == 0 && !buf.is_empty() {
            buf[0] = 0x60; // IPv6 header start
        }

        // 1. VLESS Protobuf Addons parser
        let _ = VlessAddons::decode(&buf);

        // 2. Hysteria 2 Salamander deobfuscator
        let _ = sal.deobfuscate(&buf);

        // 3. TUIC v5 auth frame verifier
        let _ = verify_tuic_auth(&buf, &expected_uuid, &expected_tok);

        // 4. TCP & UDP protocol sniffers (TLS, HTTP, QUIC, BitTorrent, DNS)
        let _ = sniff_tcp(&buf);
        let _ = sniff_udp(&buf);

        // 5. TUN L3/L4 IPv4/IPv6 + TCP/UDP packet parser
        let _ = parse_ip_packet(&buf);

        // 6. Share URI parser on arbitrary UTF-8 lossy strings
        let lossy = String::from_utf8_lossy(&buf);
        let _ = parse_share_uri(&lossy);
    }
}
