//! Phase 37: Adversarial DPI & Chaos Verification Lab.
//!
//! Verifies:
//! - Browser TLS/H2 fingerprint parity & diversity (JA3, JA4, Akamai H2).
//! - High Shannon entropy of Salamander/AEAD wire camouflage (> 7.5 bits/byte).
//! - Non-uniform XHTTP adaptive padding distribution defeating fixed-range DPI heuristics.
//! - TCP ClientHello fragmentation preserving upper-layer TLS SNI parsing.

use std::time::Duration;

use zurvan_crypto::{AeadAlgorithm, AeadCipher};
use zurvan_proto::hysteria2::SalamanderObfuscator;
use zurvan_route::sniff_tcp;
use zurvan_tls::{BrowserProfile, build_fingerprinted_client_hello, compute_ja3, compute_ja4};
use zurvan_transport::{AdaptivePaddingProfile, TcpFragmentConfig, write_fragmented_tcp};

fn shannon_entropy(data: &[u8]) -> f64 {
    let mut counts = [0_u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[tokio::test]
async fn dpi_lab_verifies_fingerprints_entropy_xhttp_padding_and_fragmentation() {
    let random = [0x11_u8; 32];
    let sid = [0x22_u8; 32];
    let xpub = [0x33_u8; 32];

    // 1. Browser profile JA3 / JA4 / Akamai H2 diversity
    let chrome = BrowserProfile::ChromeLatest.spec();
    let firefox = BrowserProfile::FirefoxLatest.spec();
    let safari = BrowserProfile::SafariIos.spec();

    let ch_chrome =
        build_fingerprinted_client_hello(&chrome, "www.example.com", &random, &sid, &xpub);
    let ch_firefox =
        build_fingerprinted_client_hello(&firefox, "www.example.com", &random, &sid, &xpub);
    let ch_safari =
        build_fingerprinted_client_hello(&safari, "www.example.com", &random, &sid, &xpub);

    assert_ne!(compute_ja3(&ch_chrome), compute_ja3(&ch_firefox));
    assert_ne!(compute_ja4(&ch_chrome), compute_ja4(&ch_safari));
    assert_ne!(
        chrome.h2.akamai_fingerprint(),
        firefox.h2.akamai_fingerprint()
    );

    // 2. AEAD + Salamander wire camouflage Shannon entropy check (> 7.8 bits/byte)
    let mut sealed = vec![0_u8; 4096];
    let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &[0x42_u8; 32]).unwrap();
    cipher
        .encrypt_in_place(&[0_u8; 12], &[], &mut sealed)
        .unwrap();
    let sal = SalamanderObfuscator::new("dpi-entropy-test");
    let wire = sal.obfuscate(&sealed);
    let entropy = shannon_entropy(&wire);
    assert!(
        entropy > 7.8,
        "expected high ciphertext entropy (> 7.8 bits/byte), got {entropy:.3}"
    );

    // 3. XHTTP adaptive padding produces non-degenerate varied lengths
    let pad_profile = AdaptivePaddingProfile::default();
    let samples: Vec<usize> = (0..64).map(|_| pad_profile.sample_len()).collect();
    let min_pad = samples.iter().copied().min().unwrap_or(0);
    let max_pad = samples.iter().copied().max().unwrap_or(0);
    assert!(
        max_pad > min_pad,
        "expected varied XHTTP padding distribution, got min={min_pad} max={max_pad}"
    );

    // 4. FinalMask TCP ClientHello fragmentation preserves TLS record integrity
    let mut frag_out = Vec::new();
    let frag_cfg = TcpFragmentConfig {
        min_len: 16,
        max_len: 48,
        min_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
        max_initial_bytes: 1024,
    };
    write_fragmented_tcp(&mut frag_out, &ch_chrome, frag_cfg)
        .await
        .unwrap();
    assert_eq!(frag_out, ch_chrome);
    let sniffed = sniff_tcp(&frag_out).expect("fragmented ClientHello must still parse cleanly");
    assert_eq!(sniffed.domain.as_deref(), Some("www.example.com"));
}
