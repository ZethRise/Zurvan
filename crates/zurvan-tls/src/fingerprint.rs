//! Browser TLS (JA3 / JA4) & HTTP/2 (Akamai) fingerprint impersonation engine.
//!
//! Ships curated, versioned browser profiles (`chrome_latest`, `firefox_latest`, `safari_ios`,
//! `safari_macos`, `edge`, `android_okhttp`, `randomized`) with exact `ClientHello` synthesis,
//! GREASE, extension permutation, `X25519MLKEM768`, ALPS, cert compression, and paired H2 settings.

use md5::{Digest as _, Md5};
use rand::seq::SliceRandom as _;
use sha2::Sha256;

/// Supported browser fingerprint impersonation profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserProfile {
    ChromeLatest,
    FirefoxLatest,
    SafariIos,
    SafariMacOs,
    Edge,
    AndroidOkHttp,
    Randomized,
}

impl BrowserProfile {
    /// Parses a profile identifier string (e.g., `"chrome"`, `"firefox"`, `"safari_ios"`).
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chrome_latest" => Some(Self::ChromeLatest),
            "firefox" | "firefox_latest" => Some(Self::FirefoxLatest),
            "safari_ios" | "ios" => Some(Self::SafariIos),
            "safari" | "safari_macos" => Some(Self::SafariMacOs),
            "edge" => Some(Self::Edge),
            "android" | "android_okhttp" => Some(Self::AndroidOkHttp),
            "random" | "randomized" => Some(Self::Randomized),
            _ => None,
        }
    }

    /// Returns the curated [`TlsFingerprintSpec`] and paired [`Http2Fingerprint`] for this profile.
    pub fn spec(self) -> TlsFingerprintSpec {
        match self {
            Self::ChromeLatest | Self::Edge => chrome_spec(self),
            Self::FirefoxLatest => firefox_spec(),
            Self::SafariIos | Self::SafariMacOs => safari_spec(self),
            Self::AndroidOkHttp => android_okhttp_spec(),
            Self::Randomized => randomized_spec(),
        }
    }
}

/// Paired HTTP/2 fingerprint parameters (`SETTINGS`, `WINDOW_UPDATE`, pseudo-header order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Fingerprint {
    /// Initial `SETTINGS` frame `(id, value)` pairs in exact wire order.
    pub settings: Vec<(u16, u32)>,
    /// Connection-level `WINDOW_UPDATE` increment sent immediately after preface.
    pub window_update: u32,
    /// Exact pseudo-header ordering for `h2` requests.
    pub pseudo_header_order: [&'static str; 4],
}

impl Http2Fingerprint {
    /// Formats the canonical Akamai HTTP/2 fingerprint (`SETTINGS|WINDOW_UPDATE|PRIORITIES|PSEUDO`).
    pub fn akamai_fingerprint(&self) -> String {
        let settings_str = self
            .settings
            .iter()
            .map(|(id, val)| format!("{id}:{val}"))
            .collect::<Vec<_>>()
            .join(";");
        let pseudo_str = self
            .pseudo_header_order
            .iter()
            .map(|h| match *h {
                ":method" => "m",
                ":authority" => "a",
                ":scheme" => "s",
                ":path" => "p",
                _ => "?",
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("{settings_str}|{}|0|{pseudo_str}", self.window_update)
    }
}

/// Complete TLS 1.3 `ClientHello` + HTTP/2 fingerprint specification.
#[derive(Debug, Clone)]
pub struct TlsFingerprintSpec {
    pub profile: BrowserProfile,
    pub cipher_suites: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub extensions: Vec<u16>,
    pub alpn: Vec<&'static str>,
    pub grease: bool,
    pub permute_extensions: bool,
    pub cert_compression: Vec<u16>,
    pub alps_alpn: Option<&'static str>,
    pub h2: Http2Fingerprint,
}

/// Returns `true` if `val` is an RFC 8701 GREASE codepoint (`0x?A?A` where high == low byte).
#[inline]
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0F0F) == 0x0A0A && (val >> 8) == (val & 0x00FF)
}

/// Synthesizes a byte-accurate browser-fingerprinted TLS 1.3 `ClientHello` record.
///
/// Used both for fingerprint verification and directly by Phase 14's REALITY client.
pub fn build_fingerprinted_client_hello(
    spec: &TlsFingerprintSpec,
    sni: &str,
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let grease_cipher = pick_grease(&mut rng);
    let grease_ext1 = pick_grease(&mut rng);
    let mut grease_ext2 = pick_grease(&mut rng);
    if grease_ext2 == grease_ext1 {
        grease_ext2 = 0xFAFA;
    }
    let grease_group = pick_grease(&mut rng);
    let grease_ver = pick_grease(&mut rng);

    // 1. Cipher suites
    let mut ciphers = Vec::with_capacity(spec.cipher_suites.len() + 1);
    if spec.grease {
        ciphers.push(grease_cipher);
    }
    ciphers.extend_from_slice(&spec.cipher_suites);

    // 2. Build individual extensions
    let mut ext_order = spec.extensions.clone();
    if spec.permute_extensions {
        ext_order.shuffle(&mut rng);
    }

    let mut exts = Vec::with_capacity(512);
    if spec.grease {
        push_ext(&mut exts, grease_ext1, &[]);
    }

    for ext_id in ext_order {
        match ext_id {
            0x0000 => push_sni_ext(&mut exts, sni),
            0x000A => push_supported_groups_ext(
                &mut exts,
                &spec.supported_groups,
                spec.grease,
                grease_group,
            ),
            0x000B => push_ext(&mut exts, 0x000B, &[0x01, 0x00]), // ec_point_formats: uncompressed
            0x000D => push_u16_list_ext(&mut exts, 0x000D, &spec.signature_algorithms),
            0x0010 => push_alpn_ext(&mut exts, &spec.alpn),
            0x001B if !spec.cert_compression.is_empty() => {
                let mut payload = Vec::with_capacity(1 + spec.cert_compression.len() * 2);
                payload.push((spec.cert_compression.len() * 2) as u8);
                for &alg in &spec.cert_compression {
                    payload.extend_from_slice(&alg.to_be_bytes());
                }
                push_ext(&mut exts, 0x001B, &payload);
            }
            0x002B => {
                // supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303)
                let mut payload = Vec::with_capacity(7);
                let len = if spec.grease { 6_u8 } else { 4_u8 };
                payload.push(len);
                if spec.grease {
                    payload.extend_from_slice(&grease_ver.to_be_bytes());
                }
                payload.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
                push_ext(&mut exts, 0x002B, &payload);
            }
            0x002D => push_ext(&mut exts, 0x002D, &[0x01, 0x01]), // psk_key_exchange_modes: psk_dhe_ke
            0x0033 => push_key_share_ext(&mut exts, x25519_pub, spec.grease, grease_group),
            0x44CD => {
                if let Some(proto) = spec.alps_alpn {
                    let mut payload = Vec::with_capacity(3 + proto.len());
                    payload.extend_from_slice(&((1 + proto.len()) as u16).to_be_bytes());
                    payload.push(proto.len() as u8);
                    payload.extend_from_slice(proto.as_bytes());
                    push_ext(&mut exts, 0x44CD, &payload);
                }
            }
            // Empty / standard marker extensions (extended_master_secret, renegotiation_info,
            // session_ticket, status_request, signed_certificate_timestamp, etc.)
            0x0005 => push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]),
            0xFF01 => push_ext(&mut exts, 0xFF01, &[0x00]),
            other => push_ext(&mut exts, other, &[]),
        }
    }

    if spec.grease {
        push_ext(&mut exts, grease_ext2, &[0x00]);
    }

    // 3. Assemble ClientHello body
    let mut body = Vec::with_capacity(64 + ciphers.len() * 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(random);
    body.push(32); // Session ID length
    body.extend_from_slice(session_id);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // Compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // 4. Wrap in Handshake (0x01) + TLS Record (0x16 0x03 0x01)
    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut record = Vec::with_capacity(5 + rec_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xFF) as u8);
    record.push(((hs_len >> 8) & 0xFF) as u8);
    record.push((hs_len & 0xFF) as u8);
    record.extend_from_slice(&body);
    record
}

/// Parsed fields from a TLS ClientHello wire record used for JA3/JA4 computation.
#[derive(Debug, Clone)]
struct ParsedClientHello {
    legacy_version: u16,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    groups: Vec<u16>,
    ec_point_formats: Vec<u8>,
    signature_algorithms: Vec<u16>,
    has_sni: bool,
    alpn_first: Option<String>,
    highest_tls_version: u16,
}

/// Computes the JA3 fingerprint `(raw_ja3_string, md5_hex)` from a raw TLS ClientHello record.
pub fn compute_ja3(record: &[u8]) -> Option<(String, String)> {
    let ch = parse_client_hello_for_fingerprint(record)?;
    let ciphers = join_u16_dec(&ch.ciphers);
    let exts = join_u16_dec(&ch.extensions);
    let groups = join_u16_dec(&ch.groups);
    let ec_fmt = ch
        .ec_point_formats
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let raw = format!("{},{ciphers},{exts},{groups},{ec_fmt}", ch.legacy_version);
    let digest = Md5::digest(raw.as_bytes());
    let hex = encode_hex(&digest);
    Some((raw, hex))
}

/// Computes the FoxIO JA4 fingerprint (`t13d..._..._...`) from a raw TLS ClientHello record.
pub fn compute_ja4(record: &[u8]) -> Option<String> {
    let ch = parse_client_hello_for_fingerprint(record)?;
    let ver = match ch.highest_tls_version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        _ => "10",
    };
    let sni_flag = if ch.has_sni { 'd' } else { 'i' };
    let cipher_cnt = ch.ciphers.len().min(99);
    let ext_cnt = ch.extensions.len().min(99);
    let alpn_code = match ch.alpn_first.as_deref() {
        Some(a) if a.len() >= 2 => {
            let b = a.as_bytes();
            format!("{}{}", b[0] as char, b[b.len() - 1] as char)
        }
        Some(a) if a.len() == 1 => format!("{a}{a}"),
        _ => "00".to_owned(),
    };

    // JA4_b: sorted cipher suites in lowercase 4-hex CSV, SHA-256 truncated to 12 hex chars.
    let mut sorted_ciphers = ch.ciphers.clone();
    sorted_ciphers.sort_unstable();
    let cipher_csv = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_prefix_12(&cipher_csv);

    // JA4_c: sorted extensions (excluding SNI 0x0000 and ALPN 0x0010) + "_" + sig_algs in original order.
    let mut sorted_exts: Vec<u16> = ch
        .extensions
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let ext_csv = sorted_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv = ch
        .signature_algorithms
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_input = if sig_csv.is_empty() {
        ext_csv
    } else {
        format!("{ext_csv}_{sig_csv}")
    };
    let ja4_c = sha256_prefix_12(&ja4_c_input);

    Some(format!(
        "t{ver}{sni_flag}{cipher_cnt:02}{ext_cnt:02}{alpn_code}_{ja4_b}_{ja4_c}"
    ))
}

fn parse_client_hello_for_fingerprint(record: &[u8]) -> Option<ParsedClientHello> {
    if record.len() < 9 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let body = &record[9..];
    if body.len() < 35 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34;
    let sid_len = usize::from(body[pos]);
    pos += 1 + sid_len;

    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if pos + cs_len > body.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    for &pair in body[pos..pos + cs_len].as_chunks::<2>().0 {
        let c = u16::from_be_bytes(pair);
        if !is_grease(c) {
            ciphers.push(c);
        }
    }
    pos += cs_len;

    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = usize::from(body[pos]);
    pos += 1 + comp_len;

    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    let mut ch = ParsedClientHello {
        legacy_version,
        ciphers,
        extensions: Vec::new(),
        groups: Vec::new(),
        ec_point_formats: Vec::new(),
        signature_algorithms: Vec::new(),
        has_sni: false,
        alpn_first: None,
        highest_tls_version: legacy_version,
    };

    parse_fingerprint_extensions(&body[pos..ext_end], &mut ch);
    Some(ch)
}

fn parse_fingerprint_extensions(ext_slice: &[u8], ch: &mut ParsedClientHello) {
    let mut pos = 0_usize;
    while pos + 4 <= ext_slice.len() {
        let ext_id = u16::from_be_bytes([ext_slice[pos], ext_slice[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([ext_slice[pos + 2], ext_slice[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_slice.len() {
            break;
        }
        let data = &ext_slice[pos..pos + ext_len];
        pos += ext_len;

        if is_grease(ext_id) {
            continue;
        }
        ch.extensions.push(ext_id);

        match ext_id {
            0x0000 if !data.is_empty() => ch.has_sni = true,
            0x000A if data.len() >= 2 => {
                for &pair in data[2..].as_chunks::<2>().0 {
                    let g = u16::from_be_bytes(pair);
                    if !is_grease(g) {
                        ch.groups.push(g);
                    }
                }
            }
            0x000B if !data.is_empty() => {
                ch.ec_point_formats.extend_from_slice(&data[1..]);
            }
            0x000D if data.len() >= 2 => {
                for &pair in data[2..].as_chunks::<2>().0 {
                    ch.signature_algorithms.push(u16::from_be_bytes(pair));
                }
            }
            0x0010 if data.len() >= 3 => {
                let len = usize::from(data[2]);
                if 3 + len <= data.len()
                    && let Ok(s) = std::str::from_utf8(&data[3..3 + len])
                {
                    ch.alpn_first = Some(s.to_owned());
                }
            }
            0x002B if !data.is_empty() => {
                for &pair in data[1..].as_chunks::<2>().0 {
                    let v = u16::from_be_bytes(pair);
                    if !is_grease(v) && v > ch.highest_tls_version {
                        ch.highest_tls_version = v;
                    }
                }
            }
            _ => {}
        }
    }
}

fn chrome_spec(profile: BrowserProfile) -> TlsFingerprintSpec {
    TlsFingerprintSpec {
        profile,
        cipher_suites: vec![
            0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
            0x009C, 0x009D, 0x002F, 0x0035,
        ],
        supported_groups: vec![0x11EC, 0x001D, 0x0017, 0x0018], // X25519MLKEM768, X25519, P-256, P-384
        signature_algorithms: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        extensions: vec![
            0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005, 0x000D, 0x0012, 0x0033,
            0x002D, 0x002B, 0x001B, 0x44CD,
        ],
        alpn: vec!["h2", "http/1.1"],
        grease: true,
        permute_extensions: true,
        cert_compression: vec![0x0002], // Brotli
        alps_alpn: Some("h2"),
        h2: Http2Fingerprint {
            settings: vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)],
            window_update: 15_663_105,
            pseudo_header_order: [":method", ":authority", ":scheme", ":path"],
        },
    }
}

fn firefox_spec() -> TlsFingerprintSpec {
    TlsFingerprintSpec {
        profile: BrowserProfile::FirefoxLatest,
        cipher_suites: vec![
            0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0xC00A, 0xC009,
            0xC013, 0xC014,
        ],
        supported_groups: vec![0x11EC, 0x001D, 0x0017, 0x0018, 0x0019],
        signature_algorithms: vec![
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
        ],
        extensions: vec![
            0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005, 0x0033, 0x002B, 0x000D, 0x002D,
            0x001C,
        ],
        alpn: vec!["h2", "http/1.1"],
        grease: false,
        permute_extensions: false,
        cert_compression: vec![],
        alps_alpn: None,
        h2: Http2Fingerprint {
            settings: vec![(1, 65_536), (4, 131_072), (5, 16_384)],
            window_update: 12_517_377,
            pseudo_header_order: [":method", ":path", ":authority", ":scheme"],
        },
    }
}

fn safari_spec(profile: BrowserProfile) -> TlsFingerprintSpec {
    TlsFingerprintSpec {
        profile,
        cipher_suites: vec![
            0x1301, 0x1302, 0x1303, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8, 0xC00A, 0xC009,
            0xC014, 0xC013,
        ],
        supported_groups: vec![0x001D, 0x0017, 0x0018, 0x0019],
        signature_algorithms: vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        extensions: vec![
            0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005, 0x000D, 0x0012, 0x0033, 0x002D,
            0x002B, 0x001B,
        ],
        alpn: vec!["h2", "http/1.1"],
        grease: true,
        permute_extensions: false,
        cert_compression: vec![0x0001], // Zlib
        alps_alpn: None,
        h2: Http2Fingerprint {
            settings: vec![(2, 0), (4, 4_194_304), (3, 100)],
            window_update: 10_485_760,
            pseudo_header_order: [":method", ":scheme", ":path", ":authority"],
        },
    }
}

fn android_okhttp_spec() -> TlsFingerprintSpec {
    TlsFingerprintSpec {
        profile: BrowserProfile::AndroidOkHttp,
        cipher_suites: vec![0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8],
        supported_groups: vec![0x001D, 0x0017, 0x0018],
        signature_algorithms: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501],
        extensions: vec![
            0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005, 0x000D, 0x0033, 0x002D,
            0x002B,
        ],
        alpn: vec!["h2", "http/1.1"],
        grease: false,
        permute_extensions: false,
        cert_compression: vec![],
        alps_alpn: None,
        h2: Http2Fingerprint {
            settings: vec![(4, 16_777_216)],
            window_update: 16_711_681,
            pseudo_header_order: [":method", ":path", ":scheme", ":authority"],
        },
    }
}

fn randomized_spec() -> TlsFingerprintSpec {
    let mut spec = chrome_spec(BrowserProfile::Randomized);
    spec.permute_extensions = true;
    spec
}

fn pick_grease(rng: &mut impl rand::Rng) -> u16 {
    const GREASE_TABLE: [u16; 16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA,
        0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    ];
    GREASE_TABLE[rng.gen_range(0..GREASE_TABLE.len())]
}

fn push_ext(out: &mut Vec<u8>, id: u16, data: &[u8]) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_sni_ext(out: &mut Vec<u8>, sni: &str) {
    let b = sni.as_bytes();
    let list_len = (3 + b.len()) as u16;
    let mut payload = Vec::with_capacity(2 + usize::from(list_len));
    payload.extend_from_slice(&list_len.to_be_bytes());
    payload.push(0x00);
    payload.extend_from_slice(&(b.len() as u16).to_be_bytes());
    payload.extend_from_slice(b);
    push_ext(out, 0x0000, &payload);
}

fn push_supported_groups_ext(out: &mut Vec<u8>, groups: &[u16], grease: bool, grease_group: u16) {
    let count = groups.len() + usize::from(grease);
    let mut payload = Vec::with_capacity(2 + count * 2);
    payload.extend_from_slice(&((count * 2) as u16).to_be_bytes());
    if grease {
        payload.extend_from_slice(&grease_group.to_be_bytes());
    }
    for &g in groups {
        payload.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(out, 0x000A, &payload);
}

fn push_u16_list_ext(out: &mut Vec<u8>, id: u16, items: &[u16]) {
    let mut payload = Vec::with_capacity(2 + items.len() * 2);
    payload.extend_from_slice(&((items.len() * 2) as u16).to_be_bytes());
    for &i in items {
        payload.extend_from_slice(&i.to_be_bytes());
    }
    push_ext(out, id, &payload);
}

fn push_alpn_ext(out: &mut Vec<u8>, protos: &[&str]) {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
    payload.extend_from_slice(&list);
    push_ext(out, 0x0010, &payload);
}

fn push_key_share_ext(out: &mut Vec<u8>, x25519_pub: &[u8; 32], grease: bool, grease_group: u16) {
    let mut entries = Vec::with_capacity(42);
    if grease {
        entries.extend_from_slice(&grease_group.to_be_bytes());
        entries.extend_from_slice(&1_u16.to_be_bytes());
        entries.push(0x00);
    }
    entries.extend_from_slice(&0x001D_u16.to_be_bytes()); // X25519
    entries.extend_from_slice(&32_u16.to_be_bytes());
    entries.extend_from_slice(x25519_pub);

    let mut payload = Vec::with_capacity(2 + entries.len());
    payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    payload.extend_from_slice(&entries);
    push_ext(out, 0x0033, &payload);
}

fn join_u16_dec(items: &[u16]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

fn sha256_prefix_12(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    encode_hex(&digest[..6])
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
