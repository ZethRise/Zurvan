use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use md5::{Digest as _, Md5};
use zurvan_common::{Result, ZurvanError};

use crate::dns_tunnel::codec::{
    DnsRecordType, base32_decode, base32_encode, build_dns_query, build_dns_response,
    extract_dns_response_payload, parse_dns_query,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IodineEncoding {
    #[default]
    Base32,
    Base64,
}

impl IodineEncoding {
    pub fn encode(self, data: &[u8]) -> String {
        match self {
            Self::Base32 => base32_encode(data),
            Self::Base64 => URL_SAFE_NO_PAD.encode(data),
        }
    }

    pub fn decode(self, text: &str) -> Result<Vec<u8>> {
        match self {
            Self::Base32 => base32_decode(text),
            Self::Base64 => URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|e| ZurvanError::Protocol(format!("iodine base64 decode error: {e}"))),
        }
    }
}

pub fn compute_iodine_login_hash(password: &str, seed: u32) -> [u8; 16] {
    let mut pw = [0_u8; 32];
    let bytes = password.as_bytes();
    let n = bytes.len().min(32);
    pw[..n].copy_from_slice(&bytes[..n]);
    let seed_bytes = seed.to_be_bytes();
    for (i, b) in pw.iter_mut().enumerate() {
        *b ^= seed_bytes[i % 4];
    }
    let digest = Md5::digest(pw);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone)]
pub struct IodineFragment {
    pub user_id: u8,
    pub seq_id: u8,
    pub frag_id: u8,
    pub is_last: bool,
    pub payload: Vec<u8>,
}

impl IodineFragment {
    pub fn encode_qname(&self, domain: &str, encoding: IodineEncoding) -> Result<String> {
        let mut hdr = Vec::with_capacity(3 + self.payload.len());
        hdr.push(self.user_id);
        hdr.push(self.seq_id);
        hdr.push((self.frag_id & 0x7f) | if self.is_last { 0x80 } else { 0 });
        hdr.extend_from_slice(&self.payload);
        let encoded = encoding.encode(&hdr);
        let mut qname = String::with_capacity(encoded.len() + domain.len() + 8);
        for chunk in encoded.as_bytes().chunks(63) {
            let s = std::str::from_utf8(chunk)
                .map_err(|e| ZurvanError::Protocol(format!("iodine utf8 error: {e}")))?;
            qname.push_str(s);
            qname.push('.');
        }
        qname.push_str(domain.trim_end_matches('.'));
        if qname.len() > 253 {
            return Err(ZurvanError::Protocol(
                "iodine qname exceeds 253 bytes".into(),
            ));
        }
        Ok(qname)
    }

    pub fn decode_qname(qname: &str, domain: &str, encoding: IodineEncoding) -> Result<Self> {
        let q = qname.trim_end_matches('.');
        let d = domain.trim_end_matches('.');
        let suffix = format!(".{d}");
        let prefix = q
            .strip_suffix(&suffix)
            .or_else(|| {
                let ql = q.to_ascii_lowercase();
                let sl = suffix.to_ascii_lowercase();
                if ql.ends_with(&sl) {
                    Some(&q[..q.len() - sl.len()])
                } else {
                    None
                }
            })
            .ok_or_else(|| ZurvanError::Protocol("iodine qname domain mismatch".into()))?;
        let joined: String = prefix.split('.').collect();
        let raw = encoding.decode(&joined)?;
        if raw.len() < 3 {
            return Err(ZurvanError::Protocol("truncated iodine fragment".into()));
        }
        Ok(Self {
            user_id: raw[0],
            seq_id: raw[1],
            frag_id: raw[2] & 0x7f,
            is_last: (raw[2] & 0x80) != 0,
            payload: raw[3..].to_vec(),
        })
    }
}

#[derive(Debug)]
struct IodineAssembly {
    frags: Vec<Option<Vec<u8>>>,
    last_idx: Option<usize>,
    created: Instant,
}

#[derive(Debug, Default)]
pub struct IodineReassembler {
    pending: HashMap<(u8, u8), IodineAssembly>,
}

impl IodineReassembler {
    pub fn push(&mut self, frag: IodineFragment) -> Option<Vec<u8>> {
        if self.pending.len() > 128 {
            let now = Instant::now();
            self.pending
                .retain(|_, v| now.duration_since(v.created) < Duration::from_secs(5));
        }
        let idx = usize::from(frag.frag_id);
        if idx >= 32 {
            return None;
        }
        let entry = self
            .pending
            .entry((frag.user_id, frag.seq_id))
            .or_insert_with(|| IodineAssembly {
                frags: vec![None; 32],
                last_idx: None,
                created: Instant::now(),
            });
        entry.frags[idx] = Some(frag.payload);
        if frag.is_last {
            entry.last_idx = Some(idx);
        }
        if let Some(last) = entry.last_idx
            && (0..=last).all(|i| entry.frags[i].is_some())
        {
            let done = self.pending.remove(&(frag.user_id, frag.seq_id))?;
            let mut out = Vec::new();
            for item in done.frags.into_iter().take(last + 1).flatten() {
                out.extend_from_slice(&item);
            }
            return Some(out);
        }
        None
    }
}

pub fn fragment_ipv4_for_iodine(
    user_id: u8,
    seq_id: u8,
    ipv4_packet: &[u8],
    max_frag_bytes: usize,
) -> Vec<IodineFragment> {
    let cap = max_frag_bytes.max(32);
    let chunks: Vec<&[u8]> = ipv4_packet.chunks(cap).collect();
    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| IodineFragment {
            user_id,
            seq_id,
            frag_id: i as u8,
            is_last: i + 1 == total,
            payload: c.to_vec(),
        })
        .collect()
}

pub fn build_iodine_packet_roundtrip(
    tx_id: u16,
    frag: &IodineFragment,
    domain: &str,
    rr_type: DnsRecordType,
    encoding: IodineEncoding,
    downstream_ip_packet: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let qname = frag.encode_qname(domain, encoding)?;
    let qbytes = build_dns_query(tx_id, &qname, rr_type, 1232)?;
    let parsed = parse_dns_query(&qbytes)?;
    let rbytes = build_dns_response(&parsed, rr_type, domain, downstream_ip_packet)?;
    let (_, extracted) = extract_dns_response_payload(&rbytes, rr_type, domain)?;
    Ok((qbytes, extracted))
}
