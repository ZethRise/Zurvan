//! Xray-core XUDP (`Mux.Cool` v2 + BLAKE3 `GlobalID`) full-cone UDP multiplexing codec.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, BytesMut};
use zurvan_common::{Address, Host, Result, ZurvanError};

/// XUDP frame status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum XudpStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

impl XudpStatus {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            other => Err(ZurvanError::Protocol(format!(
                "invalid XUDP status byte: {other:#x}"
            ))),
        }
    }
}

/// XUDP option flags.
pub mod xudp_opt {
    pub const DATA: u8 = 0x01;
    pub const ERROR: u8 = 0x02;
}

/// Compute a deterministic 8-byte Xray XUDP `GlobalID` from a per-instance 32-byte base key
/// and the client's source `SocketAddr` (Full-Cone NAT session identity across connections).
pub fn compute_xudp_global_id(base_key: &[u8; 32], source: SocketAddr) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new_keyed(base_key);
    match source.ip() {
        IpAddr::V4(v4) => hasher.update(&v4.octets()),
        IpAddr::V6(v6) => hasher.update(&v6.octets()),
    };
    hasher.update(&source.port().to_be_bytes());
    let digest = hasher.finalize();
    let mut gid = [0_u8; 8];
    gid.copy_from_slice(&digest.as_bytes()[..8]);
    gid
}

/// Single Xray XUDP wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpFrame {
    pub session_id: u16,
    pub status: XudpStatus,
    pub option: u8,
    pub destination: Option<Address>,
    pub global_id: Option<[u8; 8]>,
    pub payload: Vec<u8>,
}

/// Encode an [`XudpFrame`] into Xray-core's length-prefixed XUDP wire format.
pub fn encode_xudp_frame(frame: &XudpFrame) -> Result<Vec<u8>> {
    let mut meta = BytesMut::with_capacity(48);
    meta.put_u16(frame.session_id);
    meta.put_u8(frame.status as u8);
    meta.put_u8(frame.option);

    if let Some(dest) = &frame.destination {
        meta.put_u8(0x02); // Network::UDP
        meta.put_u16(dest.port);
        match &dest.host {
            Host::Ip(IpAddr::V4(v4)) => {
                meta.put_u8(0x01);
                meta.put_slice(&v4.octets());
            }
            Host::Domain(dom) => {
                let len = u8::try_from(dom.len())
                    .map_err(|_| ZurvanError::Protocol("XUDP domain exceeds 255 bytes".into()))?;
                meta.put_u8(0x02);
                meta.put_u8(len);
                meta.put_slice(dom.as_bytes());
            }
            Host::Ip(IpAddr::V6(v6)) => {
                meta.put_u8(0x03);
                meta.put_slice(&v6.octets());
            }
        }
        if frame.status == XudpStatus::New
            && let Some(gid) = frame.global_id
        {
            meta.put_slice(&gid);
        }
    }

    let meta_len = u16::try_from(meta.len())
        .map_err(|_| ZurvanError::Protocol("XUDP metadata exceeds u16".into()))?;
    let mut out = BytesMut::with_capacity(2 + meta.len() + 2 + frame.payload.len());
    out.put_u16(meta_len);
    out.put_slice(&meta);

    if (frame.option & xudp_opt::DATA) != 0 {
        let data_len = u16::try_from(frame.payload.len())
            .map_err(|_| ZurvanError::Protocol("XUDP payload exceeds 65535 bytes".into()))?;
        out.put_u16(data_len);
        out.put_slice(&frame.payload);
    }
    Ok(out.to_vec())
}

/// Decode an [`XudpFrame`] from `raw`, returning `(frame, bytes_consumed)`.
#[allow(clippy::too_many_lines)]
pub fn decode_xudp_frame(raw: &[u8]) -> Result<(XudpFrame, usize)> {
    if raw.len() < 2 {
        return Err(ZurvanError::Protocol("truncated XUDP frame length".into()));
    }
    let meta_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
    if meta_len < 4 || raw.len() < 2 + meta_len {
        return Err(ZurvanError::Protocol("truncated XUDP metadata".into()));
    }
    let meta = &raw[2..2 + meta_len];
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = XudpStatus::from_u8(meta[2])?;
    let option = meta[3];

    let mut pos = 4;
    let mut destination = None;
    let mut global_id = None;
    if pos < meta.len() {
        if pos + 4 > meta.len() {
            return Err(ZurvanError::Protocol(
                "truncated XUDP address header".into(),
            ));
        }
        let port = u16::from_be_bytes([meta[pos + 1], meta[pos + 2]]);
        let atyp = meta[pos + 3];
        pos += 4;
        let addr = match atyp {
            0x01 => {
                if pos + 4 > meta.len() {
                    return Err(ZurvanError::Protocol("truncated XUDP IPv4".into()));
                }
                let ip = IpAddr::V4(Ipv4Addr::new(
                    meta[pos],
                    meta[pos + 1],
                    meta[pos + 2],
                    meta[pos + 3],
                ));
                pos += 4;
                Address::from_socket_addr(SocketAddr::new(ip, port))
            }
            0x02 => {
                if pos >= meta.len() {
                    return Err(ZurvanError::Protocol("truncated XUDP domain len".into()));
                }
                let dlen = usize::from(meta[pos]);
                pos += 1;
                if pos + dlen > meta.len() {
                    return Err(ZurvanError::Protocol("truncated XUDP domain".into()));
                }
                let dom = String::from_utf8_lossy(&meta[pos..pos + dlen]).into_owned();
                pos += dlen;
                Address::from_domain(dom, port)
            }
            0x03 => {
                if pos + 16 > meta.len() {
                    return Err(ZurvanError::Protocol("truncated XUDP IPv6".into()));
                }
                let mut oct = [0_u8; 16];
                oct.copy_from_slice(&meta[pos..pos + 16]);
                pos += 16;
                Address::from_socket_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
            }
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported XUDP atyp: {other:#x}"
                )));
            }
        };
        destination = Some(addr);
        if status == XudpStatus::New && pos + 8 <= meta.len() {
            let mut gid = [0_u8; 8];
            gid.copy_from_slice(&meta[pos..pos + 8]);
            global_id = Some(gid);
        }
    }

    let mut consumed = 2 + meta_len;
    let payload = if (option & xudp_opt::DATA) != 0 {
        if consumed + 2 > raw.len() {
            return Err(ZurvanError::Protocol(
                "truncated XUDP payload length".into(),
            ));
        }
        let dlen = usize::from(u16::from_be_bytes([raw[consumed], raw[consumed + 1]]));
        consumed += 2;
        if consumed + dlen > raw.len() {
            return Err(ZurvanError::Protocol("truncated XUDP payload body".into()));
        }
        let bytes = raw[consumed..consumed + dlen].to_vec();
        consumed += dlen;
        bytes
    } else {
        Vec::new()
    };

    Ok((
        XudpFrame {
            session_id,
            status,
            option,
            destination,
            global_id,
            payload,
        },
        consumed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_global_id_and_frame_roundtrip() {
        let base_key = [0x42_u8; 32];
        let src: SocketAddr = "172.19.0.1:54321".parse().unwrap();
        let gid1 = compute_xudp_global_id(&base_key, src);
        let gid2 = compute_xudp_global_id(&base_key, src);
        assert_eq!(gid1, gid2);
        assert_ne!(
            gid1,
            compute_xudp_global_id(&base_key, "172.19.0.1:54322".parse().unwrap())
        );

        let frame = XudpFrame {
            session_id: 7,
            status: XudpStatus::New,
            option: xudp_opt::DATA,
            destination: Some(Address::from_domain("dns.quad9.net", 53)),
            global_id: Some(gid1),
            payload: b"hello-xudp".to_vec(),
        };
        let wire = encode_xudp_frame(&frame).unwrap();
        let (decoded, used) = decode_xudp_frame(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded, frame);
    }
}
