//! Zero-allocation HTTP/1.x, BitTorrent, and DNS protocol sniffers.

const HTTP_METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Zero-allocation HTTP/1.x `Host` header sniffer.
pub fn sniff_http_host(buf: &[u8]) -> Option<&str> {
    if !HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }

    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let host_val = val.trim();
            // Strip optional :port (handling IPv6 bracketed literals safely).
            let clean = if let Some(rest) = host_val.strip_prefix('[') {
                rest.split(']').next().unwrap_or(host_val)
            } else {
                host_val.split(':').next().unwrap_or(host_val)
            };
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// Detects BitTorrent peer wire protocol handshake (`\x13BitTorrent protocol`).
pub fn is_bittorrent(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[0] == 19 && &buf[1..20] == b"BitTorrent protocol"
}

/// Detects a standard UDP DNS query header (QR=0, OPCODE=0, QDCOUNT >= 1, ANCOUNT=0).
pub fn is_dns_udp_query(buf: &[u8]) -> bool {
    if buf.len() < 17 {
        return false;
    }
    let flags_hi = buf[2];
    let qr = (flags_hi & 0x80) != 0;
    let opcode = (flags_hi >> 3) & 0x0F;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    !qr && opcode == 0 && (1..=4).contains(&qdcount) && ancount == 0
}

/// Detects a 2-byte length-prefixed TCP DNS query.
pub fn is_dns_tcp_query(buf: &[u8]) -> bool {
    if buf.len() < 19 {
        return false;
    }
    let declared = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    (17..=4096).contains(&declared) && is_dns_udp_query(&buf[2..])
}
