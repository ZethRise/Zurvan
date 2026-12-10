use std::net::{Ipv4Addr, Ipv6Addr};

pub const WELL_KNOWN_NAT64_PREFIX: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Translator {
    prefix96: [u8; 12],
}

impl Default for Nat64Translator {
    fn default() -> Self {
        Self {
            prefix96: WELL_KNOWN_NAT64_PREFIX,
        }
    }
}

impl Nat64Translator {
    pub const fn new(prefix96: [u8; 12]) -> Self {
        Self { prefix96 }
    }

    pub fn synthesize_ipv6(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let mut octets = [0_u8; 16];
        octets[..12].copy_from_slice(&self.prefix96);
        octets[12..16].copy_from_slice(&v4.octets());
        Ipv6Addr::from(octets)
    }

    pub fn extract_ipv4(&self, v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let octets = v6.octets();
        if octets[..12] != self.prefix96 {
            return None;
        }
        Some(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
    }

    pub fn translate_v4_to_v6_header(
        &self,
        src_v4: Ipv4Addr,
        dst_v4: Ipv4Addr,
        next_header: u8,
        hop_limit: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let src_v6 = self.synthesize_ipv6(src_v4);
        let dst_v6 = self.synthesize_ipv6(dst_v4);
        let mut out = Vec::with_capacity(40 + payload.len());
        out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.push(next_header);
        out.push(hop_limit);
        out.extend_from_slice(&src_v6.octets());
        out.extend_from_slice(&dst_v6.octets());
        out.extend_from_slice(payload);
        out
    }
}
