//! RFC 9001 QUIC Initial packet decryption (QUIC v1 & v2) to extract TLS ClientHello SNI & ALPN.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::sniff::tls::{OwnedTlsSniff, parse_client_hello_handshake};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Decrypts an RFC 9001 QUIC Initial packet (v1 or v2) and extracts TLS ClientHello SNI & ALPN.
pub fn sniff_quic_initial(packet: &[u8]) -> Option<OwnedTlsSniff> {
    // Minimum long-header Initial packet size
    if packet.len() < 40 {
        return None;
    }

    let first = packet[0];
    // Long header bit (0x80) and fixed bit (0x40) must both be set.
    if (first & 0xC0) != 0xC0 {
        return None;
    }

    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let packet_type = (first & 0x30) >> 4;

    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1 if packet_type == 0x00 => (
            &QUIC_V1_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        ),
        QUIC_V2 if packet_type == 0x01 => (
            &QUIC_V2_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        ),
        _ => return None,
    };

    let mut pos = 5_usize;
    let dcid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > packet.len() {
        return None;
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if scid_len > 20 || pos + scid_len > packet.len() {
        return None;
    }
    pos += scid_len;

    // Token length (varint) + token bytes
    let (token_len, consumed) = decode_varint(&packet[pos..])?;
    pos += consumed;
    let token_len = usize::try_from(token_len).ok()?;
    if pos + token_len > packet.len() {
        return None;
    }
    pos += token_len;

    // Length (varint) covering packet number + encrypted payload + 16-byte GCM tag
    let (pkt_len, consumed) = decode_varint(&packet[pos..])?;
    pos += consumed;
    let pkt_len = usize::try_from(pkt_len).ok()?;
    let pn_offset = pos;
    if pn_offset + pkt_len > packet.len() || pkt_len < 20 {
        return None;
    }

    // Derive RFC 9001 client initial keys
    let (key, iv, hp_key) = derive_client_initial_keys(salt, dcid, key_label, iv_label, hp_label)?;

    // Header protection sample is 16 bytes starting at pn_offset + 4
    let sample_start = pn_offset + 4;
    if sample_start + 16 > packet.len() {
        return None;
    }
    let mut mask = GenericArray::clone_from_slice(&packet[sample_start..sample_start + 16]);
    let hp_cipher = Aes128::new_from_slice(&hp_key).ok()?;
    hp_cipher.encrypt_block(&mut mask);

    let unmasked_first = first ^ (mask[0] & 0x0F);
    let pn_len = usize::from(unmasked_first & 0x03) + 1;
    if pn_offset + pn_len + 16 > pn_offset + pkt_len {
        return None;
    }

    // Reconstruct unmasked header (AAD) and packet number on the stack.
    let mut header = Vec::with_capacity(pn_offset + pn_len);
    header.extend_from_slice(&packet[..pn_offset + pn_len]);
    header[0] = unmasked_first;

    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }

    // Construct 12-byte AEAD nonce = iv XOR (zero-padded 64-bit packet number)
    let mut nonce_bytes = iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let payload_start = pn_offset + pn_len;
    let payload_end = pn_offset + pkt_len;
    let mut plaintext = packet[payload_start..payload_end].to_vec();

    let aead = Aes128Gcm::new_from_slice(&key).ok()?;
    aead.decrypt_in_place(Nonce::from_slice(&nonce_bytes), &header, &mut plaintext)
        .ok()?;

    // Extract CRYPTO frames (frame type 0x06) and pass reassembled ClientHello to TLS sniffer.
    let crypto_data = extract_crypto_stream(&plaintext)?;
    let tls = parse_client_hello_handshake(&crypto_data)?;
    Some(OwnedTlsSniff {
        sni: tls.sni.map(str::to_owned),
        alpn: tls.alpn.map(str::to_owned),
    })
}

/// Helper used by tests and benchmarks to build a valid encrypted RFC 9001 QUIC v1 Initial packet
/// carrying `client_hello` in a CRYPTO frame.
pub fn build_test_quic_v1_initial_packet(dcid: &[u8], client_hello: &[u8]) -> Option<Vec<u8>> {
    let (key, iv, hp_key) =
        derive_client_initial_keys(&QUIC_V1_SALT, dcid, b"quic key", b"quic iv", b"quic hp")?;

    // Build CRYPTO frame (type 0x06, offset 0, len, data) + PADDING to >= 32 bytes.
    let mut plaintext = Vec::with_capacity(client_hello.len() + 32);
    plaintext.push(0x06); // CRYPTO
    plaintext.push(0x00); // offset = 0
    encode_varint(client_hello.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(client_hello);
    while plaintext.len() < 32 {
        plaintext.push(0x00); // PADDING
    }

    let pn_len = 2_usize;
    let pn: u64 = 1;
    let pkt_len = pn_len + plaintext.len() + 16; // pn + payload + tag

    let mut header = Vec::with_capacity(64);
    header.push(0xC0 | u8::try_from(pn_len - 1).ok()?); // Long + Fixed + Initial + pn_len
    header.extend_from_slice(&QUIC_V1.to_be_bytes());
    header.push(u8::try_from(dcid.len()).ok()?);
    header.extend_from_slice(dcid);
    header.push(0); // scid_len = 0
    header.push(0); // token_len = 0
    encode_varint(pkt_len as u64, &mut header);
    let pn_offset = header.len();
    header.extend_from_slice(&(pn as u16).to_be_bytes());

    let mut nonce_bytes = iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let aead = Aes128Gcm::new_from_slice(&key).ok()?;
    aead.encrypt_in_place(Nonce::from_slice(&nonce_bytes), &header, &mut plaintext)
        .ok()?;

    let mut packet = header;
    packet.extend_from_slice(&plaintext);

    // Apply header protection
    let sample_start = pn_offset + 4;
    let mut mask = GenericArray::clone_from_slice(&packet[sample_start..sample_start + 16]);
    let hp_cipher = Aes128::new_from_slice(&hp_key).ok()?;
    hp_cipher.encrypt_block(&mut mask);

    packet[0] ^= mask[0] & 0x0F;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }

    Some(packet)
}

fn derive_client_initial_keys(
    salt: &[u8],
    dcid: &[u8],
    key_label: &[u8],
    iv_label: &[u8],
    hp_label: &[u8],
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_secret = [0_u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret)?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;
    let mut key = [0_u8; 16];
    let mut iv = [0_u8; 12];
    let mut hp = [0_u8; 16];
    hkdf_expand_label(&client_hkdf, key_label, &mut key)?;
    hkdf_expand_label(&client_hkdf, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hkdf, hp_label, &mut hp)?;
    Some((key, iv, hp))
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    let mut info = [0_u8; 64];
    let out_len = u16::try_from(out.len()).ok()?;
    info[0..2].copy_from_slice(&out_len.to_be_bytes());
    info[2] = u8::try_from(full_label_len).ok()?;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // empty context
    let info_len = 10 + label.len();
    hkdf.expand(&info[..info_len], out).ok()
}

fn extract_crypto_stream(frames: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0_usize;
    let mut segments: Vec<(usize, &[u8])> = Vec::new();
    let mut max_end = 0_usize;

    while pos < frames.len() {
        let frame_type = frames[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => {} // PADDING / PING
            0x06 => {
                let (offset, c1) = decode_varint(&frames[pos..])?;
                pos += c1;
                let (len, c2) = decode_varint(&frames[pos..])?;
                pos += c2;
                let offset = usize::try_from(offset).ok()?;
                let len = usize::try_from(len).ok()?;
                if pos + len > frames.len() {
                    return None;
                }
                let end = offset.checked_add(len)?;
                if end > 16 * 1024 {
                    return None;
                }
                max_end = max_end.max(end);
                segments.push((offset, &frames[pos..pos + len]));
                pos += len;
            }
            _ => break,
        }
    }

    if segments.is_empty() || max_end == 0 {
        return None;
    }

    let mut reassembled = vec![0_u8; max_end];
    for (offset, data) in segments {
        reassembled[offset..offset + data.len()].copy_from_slice(data);
    }
    Some(reassembled)
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1_usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}
