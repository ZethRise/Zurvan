use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ipnet::IpNet;
use zurvan_common::{Result, ZurvanError};

use crate::zrs::{RuleSetCompiler, RuleSetData, encode_zrs};

pub const SRS_MAGIC: [u8; 3] = *b"SRS";
pub const SRS_VERSION_1: u8 = 1;
pub const SRS_VERSION_2: u8 = 2;
pub const SRS_VERSION_3: u8 = 3;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_FINAL: u8 = 0xFF;

#[derive(Debug, Clone, Default)]
pub struct SrsDecoded {
    pub version: u8,
    pub data: RuleSetData,
    pub domain_regexes: Vec<String>,
    pub ports: Vec<u16>,
    pub process_names: Vec<String>,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| ZurvanError::Protocol("SRS unexpected EOF".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let s = self.read_exact(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let s = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ZurvanError::Protocol("SRS length overflow".into()))?;
        if end > self.buf.len() {
            return Err(ZurvanError::Protocol("SRS truncated payload".into()));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(ZurvanError::Protocol("SRS uvarint overflow".into()));
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err(ZurvanError::Protocol("SRS uvarint too long".into()))
    }

    fn read_string(&mut self) -> Result<String> {
        let len = usize::try_from(self.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS string length overflow".into()))?;
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|e| ZurvanError::Protocol(format!("SRS invalid UTF-8: {e}")))
    }

    fn read_string_list(&mut self) -> Result<Vec<String>> {
        let count = usize::try_from(self.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS list count overflow".into()))?;
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }
}

fn read_ip_set(cur: &mut Cursor<'_>, compiler: Option<&mut RuleSetCompiler>) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver != 1 {
        return Err(ZurvanError::Protocol(format!(
            "unsupported SRS ipset version: {ver}"
        )));
    }
    let count = cur.read_u64_be()?;
    let mut comp = compiler;
    for _ in 0..count {
        let from_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS ip from len overflow".into()))?;
        let from_bytes = cur.read_exact(from_len)?;
        let to_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS ip to len overflow".into()))?;
        let to_bytes = cur.read_exact(to_len)?;
        if let Some(c) = comp.as_deref_mut() {
            match (from_bytes.len(), to_bytes.len()) {
                (4, 4) => {
                    let lo = u32::from_be_bytes([
                        from_bytes[0],
                        from_bytes[1],
                        from_bytes[2],
                        from_bytes[3],
                    ]);
                    let hi = u32::from_be_bytes([
                        to_bytes[0],
                        to_bytes[1],
                        to_bytes[2],
                        to_bytes[3],
                    ]);
                    add_v4_range_as_cidrs(c, lo, hi);
                }
                (16, 16) => {
                    let mut a = [0_u8; 16];
                    let mut b = [0_u8; 16];
                    a.copy_from_slice(from_bytes);
                    b.copy_from_slice(to_bytes);
                    let lo = u128::from_be_bytes(a);
                    let hi = u128::from_be_bytes(b);
                    if lo == hi {
                        if let Ok(net) = IpNet::new(IpAddr::V6(Ipv6Addr::from(lo)), 128) {
                            c.add_cidr(net);
                        }
                    } else {
                        let diff = lo ^ hi;
                        let prefix = diff.leading_zeros() as u8;
                        if let Ok(net) = IpNet::new(IpAddr::V6(Ipv6Addr::from(lo)), prefix) {
                            c.add_cidr(net);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn add_v4_range_as_cidrs(compiler: &mut RuleSetCompiler, mut start: u32, end: u32) {
    while start <= end {
        let tz = if start == 0 { 32 } else { start.trailing_zeros() };
        let mut max_size = 1_u64 << tz;
        let rem = u64::from(end) - u64::from(start) + 1;
        while max_size > rem {
            max_size >>= 1;
        }
        let prefix = 32 - max_size.trailing_zeros() as u8;
        if let Ok(net) = IpNet::new(IpAddr::V4(Ipv4Addr::from(start)), prefix) {
            compiler.add_cidr(net);
        }
        let next = u64::from(start) + max_size;
        if next > u64::from(u32::MAX) {
            break;
        }
        start = next as u32;
    }
}

fn read_domain_item(cur: &mut Cursor<'_>, compiler: &mut RuleSetCompiler) -> Result<()> {
    let ver = cur.read_u8()?;
    if ver == 0 {
        let list = cur.read_string_list()?;
        for d in list {
            if let Some(sfx) = d.strip_prefix('.') {
                compiler.add_suffix_domain(sfx);
            } else {
                compiler.add_exact_domain(&d);
            }
        }
        return Ok(());
    }
    if ver == 1 {
        let leaves_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain leaves overflow".into()))?;
        let _leaves = cur.read_exact(leaves_len * 8)?;
        let label_bit_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain bitlen overflow".into()))?;
        let _label_bits = cur.read_exact(label_bit_len * 8)?;
        let labels_len = usize::try_from(cur.read_uvarint()?)
            .map_err(|_| ZurvanError::Protocol("SRS domain labels overflow".into()))?;
        let labels = cur.read_exact(labels_len)?;
        if let Ok(text) = std::str::from_utf8(labels) {
            for part in text.split('\0').filter(|s| !s.is_empty()) {
                if let Some(sfx) = part.strip_prefix('.') {
                    compiler.add_suffix_domain(sfx);
                } else {
                    compiler.add_exact_domain(part);
                }
            }
        }
        return Ok(());
    }
    Err(ZurvanError::Protocol(format!(
        "unsupported SRS domain matcher version: {ver}"
    )))
}

fn read_rule(
    cur: &mut Cursor<'_>,
    compiler: &mut RuleSetCompiler,
    decoded: &mut SrsDecoded,
) -> Result<()> {
    let rule_type = cur.read_u8()?;
    match rule_type {
        0 => loop {
            let item = cur.read_u8()?;
            match item {
                ITEM_FINAL => {
                    let _invert = cur.read_u8()?;
                    return Ok(());
                }
                ITEM_QUERY_TYPE | ITEM_SOURCE_PORT => {
                    let count = usize::try_from(cur.read_uvarint()?)
                        .map_err(|_| ZurvanError::Protocol("SRS u16 list overflow".into()))?;
                    for _ in 0..count {
                        let _ = cur.read_u16_be()?;
                    }
                }
                ITEM_PORT => {
                    let count = usize::try_from(cur.read_uvarint()?)
                        .map_err(|_| ZurvanError::Protocol("SRS port count overflow".into()))?;
                    for _ in 0..count {
                        decoded.ports.push(cur.read_u16_be()?);
                    }
                }
                ITEM_DOMAIN => read_domain_item(cur, compiler)?,
                ITEM_DOMAIN_KEYWORD => {
                    for kw in cur.read_string_list()? {
                        compiler.add_keyword(&kw);
                    }
                }
                ITEM_DOMAIN_REGEX => {
                    decoded.domain_regexes.extend(cur.read_string_list()?);
                }
                ITEM_IP_CIDR => read_ip_set(cur, Some(compiler))?,
                ITEM_SOURCE_IP_CIDR => read_ip_set(cur, None)?,
                ITEM_PROCESS_NAME => {
                    decoded.process_names.extend(cur.read_string_list()?);
                }
                ITEM_NETWORK
                | ITEM_SOURCE_PORT_RANGE
                | ITEM_PORT_RANGE
                | ITEM_PROCESS_PATH
                | ITEM_PACKAGE_NAME
                | ITEM_WIFI_SSID
                | ITEM_WIFI_BSSID
                | ITEM_ADGUARD_DOMAIN
                | ITEM_PROCESS_PATH_REGEX => {
                    let _ = cur.read_string_list()?;
                }
                ITEM_NETWORK_TYPE => {
                    let count = usize::try_from(cur.read_uvarint()?)
                        .map_err(|_| ZurvanError::Protocol("SRS net type overflow".into()))?;
                    let _ = cur.read_exact(count)?;
                }
                ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
                other => {
                    return Err(ZurvanError::Protocol(format!(
                        "unknown SRS rule item tag: {other}"
                    )));
                }
            }
        },
        1 => {
            let _mode = cur.read_u8()?;
            let count = usize::try_from(cur.read_uvarint()?)
                .map_err(|_| ZurvanError::Protocol("SRS logical subrule overflow".into()))?;
            for _ in 0..count {
                read_rule(cur, compiler, decoded)?;
            }
            let _invert = cur.read_u8()?;
            Ok(())
        }
        other => Err(ZurvanError::Protocol(format!(
            "unknown SRS rule type: {other}"
        ))),
    }
}

pub fn is_srs_bytes(raw: &[u8]) -> bool {
    raw.len() >= 4 && raw[..3] == SRS_MAGIC
}

pub fn decode_srs(raw: &[u8]) -> Result<SrsDecoded> {
    if !is_srs_bytes(raw) {
        return Err(ZurvanError::Protocol("invalid SRS magic header".into()));
    }
    let version = raw[3];
    if !(SRS_VERSION_1..=SRS_VERSION_3).contains(&version) {
        return Err(ZurvanError::Protocol(format!(
            "unsupported SRS version: {version}"
        )));
    }
    let mut zlib = ZlibDecoder::new(&raw[4..]);
    let mut inflated = Vec::new();
    zlib.read_to_end(&mut inflated)
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib inflate failed: {e}")))?;

    let mut cur = Cursor::new(&inflated);
    let rule_count = usize::try_from(cur.read_uvarint()?)
        .map_err(|_| ZurvanError::Protocol("SRS rule count overflow".into()))?;
    let mut compiler = RuleSetCompiler::new();
    let mut decoded = SrsDecoded {
        version,
        ..SrsDecoded::default()
    };
    for _ in 0..rule_count {
        read_rule(&mut cur, &mut compiler, &mut decoded)?;
    }
    decoded.data = compiler.finish();
    Ok(decoded)
}

pub fn compile_srs_bytes_to_zrs(raw: &[u8]) -> Result<Vec<u8>> {
    let decoded = decode_srs(raw)?;
    encode_zrs(&decoded.data)
}

fn write_uvarint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push(((x as u8) & 0x7f) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    write_uvarint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub fn encode_srs(data: &RuleSetData, version: u8) -> Result<Vec<u8>> {
    use std::io::Write as _;
    let mut body = Vec::new();
    write_uvarint(&mut body, 1);
    body.push(0);

    let mut domains = Vec::with_capacity(data.exact_domains.len() + data.suffix_domains.len());
    for d in &data.exact_domains {
        domains.push(d.clone());
    }
    for s in &data.suffix_domains {
        domains.push(format!(".{s}"));
    }
    if !domains.is_empty() {
        body.push(ITEM_DOMAIN);
        body.push(0);
        write_uvarint(&mut body, domains.len() as u64);
        for d in &domains {
            write_string(&mut body, d);
        }
    }
    if !data.keywords.is_empty() {
        body.push(ITEM_DOMAIN_KEYWORD);
        write_uvarint(&mut body, data.keywords.len() as u64);
        for k in &data.keywords {
            write_string(&mut body, k);
        }
    }
    let ip_count = data.v4_ranges.len() + data.v6_ranges.len();
    if ip_count > 0 {
        body.push(ITEM_IP_CIDR);
        body.push(1);
        body.extend_from_slice(&(ip_count as u64).to_be_bytes());
        for (lo, hi) in &data.v4_ranges {
            write_uvarint(&mut body, 4);
            body.extend_from_slice(&lo.to_be_bytes());
            write_uvarint(&mut body, 4);
            body.extend_from_slice(&hi.to_be_bytes());
        }
        for (lo, hi) in &data.v6_ranges {
            write_uvarint(&mut body, 16);
            body.extend_from_slice(&lo.to_be_bytes());
            write_uvarint(&mut body, 16);
            body.extend_from_slice(&hi.to_be_bytes());
        }
    }
    body.push(ITEM_FINAL);
    body.push(0);

    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&SRS_MAGIC);
    out.push(version.clamp(SRS_VERSION_1, SRS_VERSION_3));
    let mut enc = ZlibEncoder::new(out, Compression::default());
    enc.write_all(&body)
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib compress: {e}")))?;
    enc.finish()
        .map_err(|e| ZurvanError::Protocol(format!("SRS zlib finish: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srs_encode_and_decode_roundtrip_all_rule_types() {
        let mut comp = RuleSetCompiler::new();
        comp.add_exact_domain("api.openai.com");
        comp.add_suffix_domain("google.com");
        comp.add_keyword("ads-tracker");
        comp.add_cidr("1.1.1.0/24".parse().unwrap());
        comp.add_cidr("2606:4700::/32".parse().unwrap());
        let data = comp.finish();

        let encoded = encode_srs(&data, SRS_VERSION_3).unwrap();
        assert!(is_srs_bytes(&encoded));
        let decoded = decode_srs(&encoded).unwrap();
        assert_eq!(decoded.version, SRS_VERSION_3);
        assert_eq!(decoded.data.exact_domains, vec!["api.openai.com"]);
        assert_eq!(decoded.data.suffix_domains, vec!["google.com"]);
        assert_eq!(decoded.data.keywords, vec!["ads-tracker"]);
        assert_eq!(decoded.data.v4_ranges.len(), 1);
        assert_eq!(decoded.data.v6_ranges.len(), 1);

        let zrs_bytes = compile_srs_bytes_to_zrs(&encoded).unwrap();
        assert_eq!(&zrs_bytes[..4], b"ZRS1");
    }
}
