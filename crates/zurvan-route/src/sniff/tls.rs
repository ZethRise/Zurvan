//! Zero-allocation TLS ClientHello SNI & ALPN sniffer (including fragmented records).

/// Borrowed TLS sniffing result referencing slices of the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsSniff<'a> {
    pub sni: Option<&'a str>,
    pub alpn: Option<&'a str>,
}

/// Owned TLS sniffing result (used when ClientHello spans multiple TLS records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedTlsSniff {
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

/// Zero-allocation parser for a single-record TLS ClientHello.
pub fn sniff_tls_single_record(buf: &[u8]) -> Option<TlsSniff<'_>> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let end = 5usize.checked_add(rec_len)?.min(buf.len());
    parse_client_hello_handshake(&buf[5..end])
}

/// Parses TLS ClientHello across single or multiple fragmented TLS handshake records.
pub fn sniff_tls_any(buf: &[u8]) -> Option<OwnedTlsSniff> {
    if let Some(single) = sniff_tls_single_record(buf)
        && (single.sni.is_some() || single.alpn.is_some())
    {
        return Some(OwnedTlsSniff {
            sni: single.sni.map(str::to_owned),
            alpn: single.alpn.map(str::to_owned),
        });
    }

    // Reassemble fragmented TLS handshake records (capped at 16 KiB).
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let mut handshake = Vec::with_capacity(buf.len().min(16 * 1024));
    let mut offset = 0_usize;
    while offset + 5 <= buf.len() {
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            break;
        }
        let rec_len = usize::from(u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]));
        let start = offset + 5;
        let end = start.saturating_add(rec_len).min(buf.len());
        let remaining_cap = (16_usize * 1024).saturating_sub(handshake.len());
        let take = (end - start).min(remaining_cap);
        handshake.extend_from_slice(&buf[start..start + take]);
        offset = start.saturating_add(rec_len);
        if remaining_cap == 0 {
            break;
        }
    }

    let parsed = parse_client_hello_handshake(&handshake)?;
    Some(OwnedTlsSniff {
        sni: parsed.sni.map(str::to_owned),
        alpn: parsed.alpn.map(str::to_owned),
    })
}

/// Parses a raw TLS Handshake message (`0x01` ClientHello) with zero heap allocations.
/// Also reused directly by the RFC 9001 QUIC Initial CRYPTO frame sniffer.
pub fn parse_client_hello_handshake(data: &[u8]) -> Option<TlsSniff<'_>> {
    // Handshake header: msg_type (1) + length (3)
    if data.len() < 4 || data[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((usize::from(data[1])) << 16) | ((usize::from(data[2])) << 8) | usize::from(data[3]);
    let body_end = 4usize.checked_add(hs_len)?.min(data.len());
    let body = &data[4..body_end];

    // legacy_version (2) + random (32) + session_id_len (1)
    let mut pos = 34_usize;
    if body.len() <= pos {
        return None;
    }
    let session_id_len = usize::from(body[pos]);
    pos = pos.checked_add(1 + session_id_len)?;

    // cipher_suites_len (2) + cipher_suites
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos = pos.checked_add(2 + cs_len)?;

    // compression_methods_len (1) + compression_methods
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos = pos.checked_add(1 + comp_len)?;

    // extensions_len (2)
    if pos + 2 > body.len() {
        return Some(TlsSniff {
            sni: None,
            alpn: None,
        });
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(body.len());

    let mut sni: Option<&str> = None;
    let mut alpn: Option<&str> = None;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            // server_name (SNI)
            0x0000 if ext_data.len() >= 5 => {
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                let mut sp = 2_usize;
                let s_end = (2 + list_len).min(ext_data.len());
                while sp + 3 <= s_end {
                    let name_type = ext_data[sp];
                    let name_len =
                        usize::from(u16::from_be_bytes([ext_data[sp + 1], ext_data[sp + 2]]));
                    sp += 3;
                    if sp + name_len > s_end {
                        break;
                    }
                    if name_type == 0x00
                        && let Ok(host) = std::str::from_utf8(&ext_data[sp..sp + name_len])
                    {
                        sni = Some(host);
                        break;
                    }
                    sp += name_len;
                }
            }
            // application_layer_protocol_negotiation (ALPN)
            0x0010 if ext_data.len() >= 3 => {
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                let a_end = (2 + list_len).min(ext_data.len());
                if 2 < a_end {
                    let proto_len = usize::from(ext_data[2]);
                    if 3 + proto_len <= a_end
                        && let Ok(proto) = std::str::from_utf8(&ext_data[3..3 + proto_len])
                    {
                        alpn = Some(proto);
                    }
                }
            }
            _ => {}
        }

        if sni.is_some() && alpn.is_some() {
            break;
        }
    }

    Some(TlsSniff { sni, alpn })
}
