# Transports, TLS & Anti-DPI

Zurvan layers pluggable transports, post-quantum TLS 1.3, browser fingerprint impersonation, and wire-level masking cleanly underneath any stream or datagram protocol.

---

## Post-Quantum TLS & uTLS Fingerprints (`zurvan-tls`)

- **Crypto Backend**: `rustls` + `aws-lc-rs` with hardware AES-NI / SHA-NI / AVX2 / ARMv8 Crypto acceleration.
- **Post-Quantum Key Exchange**: `X25519MLKEM768` hybrid key exchange enabled by default on TLS 1.3.
- **Browser uTLS Impersonation**: Pure-Rust Chrome 131+, Firefox, and Safari ClientHello profiles featuring GREASE, ECH GREASE, ALPS, PSK session resumption, and matching JA3 / JA4 / Akamai HTTP/2 frame fingerprints.
- **Encrypted Client Hello (ECH)**: Native ECH config support to hide SNI on TLS 1.3 handshakes.

---

## REALITY

REALITY eliminates server TLS certificates and active-probing fingerprints by borrowing a real target website's TLS 1.3 identity and transparently forwarding unauthorized probes to `dest`:

```toml
[inbounds.tls]
enabled = true

[inbounds.tls.reality]
enabled = true
handshake_server = "www.example.com"
handshake_port = 443
server_names = ["www.example.com"]
private_key = "<x25519-private-key>"
short_ids = ["a1b2c3d4"]
```

Verify candidate targets before deploying:

```bash
zurvan reality-check www.example.com:443
```

---

## Stream & CDN Transports (`zurvan-transport`)

| Transport | Config `type` | Highlights |
| :--- | :--- | :--- |
| **XHTTP** | `xhttp` | Anti-leak split HTTP/2 & HTTP/3 CDN transport (`stream-one`, `stream-up`, `packet-up`) |
| **WebSocket** | `ws` | RFC 6455 with 0-RTT `max_early_data` (`Sec-WebSocket-Protocol` / `?ed=2048`) |
| **HTTPUpgrade** | `httpupgrade` | Lightweight `Upgrade: websocket` framing without WS frame overhead |
| **gRPC** | `grpc` | HTTP/2 Gun protobuf framing (`service_name`, multi-mode) compatible with Xray-core |
| **mKCP** | `mkcp` | UDP ARQ transport with optional header obfuscation |
| **Meek** | `meek` | Stateless HTTP polling transport for restrictive networks |
| **HTTP Header** | `http-header` | Custom HTTP/1.1 request/response header obfuscation |

---

## Multiplexing (`sing-mux` v1)

Zurvan supports `sing-mux` v1 (`smux`, `yamux`, and `h2mux`) with optional padding and Brutal congestion signaling to multiplex many TCP/UDP streams over fewer TLS/transport connections.

---

## QUIC & Brutal Congestion Control

`quinn`-powered QUIC (used by Hysteria 2, TUIC v5, MASQUE, and DoQ/DoH3) includes:

- **UDP GSO / GRO** batching on Linux for high throughput at low CPU cost
- **Brutal** bandwidth-paced congestion control for high-loss links
- **Live connection migration** across Wi-Fi / cellular network changes

---

## FinalMask (Wire-Level Evasion)

`finalmask` wraps raw TCP or UDP sockets for active DPI resistance:

- **TCP ClientHello Fragmentation** (also accessible via `zurvan run --fragment`) splits initial TLS records across small randomized segments with configurable inter-segment jitter.
- **UDP Wire Masking** obfuscates packet length and initial bytes (including Salamander and AmneziaWG-style junk packets).
