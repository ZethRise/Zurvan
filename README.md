# Zurvan (`v0.1.0`)

**Zurvan** is a clean-slate, memory-safe, high-performance universal proxy core written in Rust. Designed for ultra-low RSS memory, sub-microsecond routing, zero-leak long-running stability, post-quantum cryptography (`X25519MLKEM768` / `mlkem768x25519plus`), and modern censorship resilience.

## Key Capabilities

- **Zero-Allocation Data Plane:** Thread-local slab buffer pool (`4–64 KiB`), stack-pinned bidirectional relay (`3.41 GiB/s` loopback), and Linux zero-copy `splice(2)` / kTLS / `io_uring` offload support.
- **Post-Quantum & Anti-DPI TLS:** `rustls` + `aws-lc-rs` with `X25519MLKEM768` default, ECH, browser-accurate JA3/JA4/Akamai H2 fingerprints, and full **REALITY** server/client with transparent probe fallback.
- **Complete Protocol Matrix:**
  - **TCP / CDN:** VLESS v0 + `xtls-rprx-vision` + `mlkem768x25519plus`, XHTTP (bounded anti-leak reorder buffers + adaptive padding), AnyTLS, Trojan, Shadowsocks 2022 (SIP022/023), WebSocket (0-RTT Early Data), HTTPUpgrade, gRPC, Mux, SOCKS5, HTTP/1.1, Mixed.
  - **UDP / QUIC / VPN:** `quinn` QUIC + UDP GSO/GRO + Brutal congestion control + connection migration, Hysteria 2 (Salamander + port hopping), TUIC v5 (0-RTT TLS exporter), WireGuard / Cloudflare WARP / AmneziaWG, and FinalMask TCP ClientHello fragmentation + UDP wire masking.
- **Sub-Microsecond Routing & DNS:** Memory-mapped zero-copy `.zrs` rule-sets (`rkyv` + `bytecheck`, `19.3 ns` IP lookup across 50k rules), protocol sniffer (TLS, fragmented TLS, RFC 9001 QUIC Initial, HTTP, BitTorrent, DNS), DoH/DoT/UDP/TCP DNS engine, and lock-free persistent FakeIP pool.
- **TUN, Transparent Proxy & Multi-Node Intelligence:** Cross-platform userspace TUN stack with RAII route rollback, Linux `TPROXY` + `REDIRECT` + auto-`nftables`, outbound `detour` chaining, `selector`/`urltest`/`fallback`/`load-balance` groups with circuit breakers, and `arc-swap` zero-downtime hot reload (`SIGHUP`).
- **Control Plane, FFI & Embedded:** Clash-compatible REST & WebSocket API, zero-restart user management + resettable billing counters, Prometheus `/metrics`, C ABI / mobile SDK (`zurvan-ffi` with `--features mobile`), and `zurvan-lite` embedded builds.

## Quickstart

```bash
# Build release binary
cargo build --release -p zurvan-cli

# Inspect host kernel capabilities (splice, kTLS, io_uring, BBR, TUN, IPv6)
./target/release/zurvan doctor

# Generate credentials (UUID, X25519, REALITY shortId, ML-KEM-768, SS-2022 PSK)
./target/release/zurvan keygen

# Validate a configuration (TOML, JSON, or YAML)
./target/release/zurvan check -c config.toml

# Convert an existing Xray-core or sing-box JSON config to Zurvan TOML
./target/release/zurvan convert -i xray.json -o zurvan.toml

# Compile plain CIDR/domain lists or sing-box JSON rule-sets into zero-copy .zrs
./target/release/zurvan compile-rules -i geosite.json -o geosite.zrs
```

## Workspace Architecture

Zurvan is structured as 14 modular crates under `crates/`:

| Crate | Purpose |
| :--- | :--- |
| `zurvan-common` | Core traits, cancellation tree, connection tracker, slab pool, zero-alloc relay |
| `zurvan-config` | TOML/JSON/YAML schema, cross-validator, `SecretString`, Xray/sing-box converter, share URIs |
| `zurvan-net` | Socket factory, Happy Eyeballs v2, Linux `splice`/kTLS/`io_uring`, `TPROXY`/`REDIRECT` |
| `zurvan-crypto` | AEAD, X25519, NIST FIPS 203 ML-KEM-768, BLAKE3, replay filter, HW caps |
| `zurvan-tls` | `rustls`/`aws-lc-rs` PQC TLS, ECH, browser fingerprints (JA3/JA4/H2), REALITY |
| `zurvan-dns` | DNS router, `moka` SWR cache, EDNS0 ECS, persistent FakeIP pool |
| `zurvan-route` | Protocol sniffer, `prefix-trie`/reversed-label domain router, mmap `.zrs` rule-sets |
| `zurvan-transport` | XHTTP, WebSocket, HTTPUpgrade, gRPC, Mux, QUIC/Brutal, FinalMask |
| `zurvan-proto` | VLESS/Vision/PQ, AnyTLS, Trojan, SS-2022, Hysteria 2, TUIC v5, WireGuard/AmneziaWG, SOCKS5/HTTP/Mixed |
| `zurvan-tun` | Cross-platform TUN device abstraction, userspace L3→L4 stack, RAII route rollback |
| `zurvan-core` | Outbound chaining/groups/circuit breakers, `arc-swap` hot reload, anti-DoS & sandboxing |
| `zurvan-api` | Control plane user/billing API, Clash REST/WebSocket API, Prometheus `/metrics` |
| `zurvan-ffi` | C ABI / mobile SDK (`cdylib`/`staticlib`, `--features mobile`, `include/zurvan.h`) |
| `zurvan-cli` | Unified `zurvan` binary (`full` and `lite` feature profiles) |

## Benchmarks & Security

- See [benchmarks/README.md](benchmarks/README.md) for Criterion baselines and reproduction commands.
- See [SECURITY.md](SECURITY.md) for memory-safety guarantees, `unsafe` audit boundaries, and vulnerability reporting.
- See [CHANGELOG.md](CHANGELOG.md) for release notes.
