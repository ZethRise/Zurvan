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
            buf[0] = 0x45;
        } else if i % 11 == 0 && !buf.is_empty() {
            buf[0] = 0x60;
        }

        let _ = VlessAddons::decode(&buf);

        let _ = sal.deobfuscate(&buf);

        let _ = verify_tuic_auth(&buf, &expected_uuid, &expected_tok);

        let _ = sniff_tcp(&buf);
        let _ = sniff_udp(&buf);

        let _ = parse_ip_packet(&buf);

        let lossy = String::from_utf8_lossy(&buf);
        let _ = parse_share_uri(&lossy);
    }
}
