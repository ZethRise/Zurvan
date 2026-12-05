# Zurvan

<p align="center">
  <img src="logo/png/3d/color/transparent/zurvan-mark-512.png" width="168" alt="Zurvan logo">
</p>

<p align="center">
  Clean-slate, memory-safe, ultra-fast universal proxy core in Rust with post-quantum TLS, REALITY, XHTTP, Hysteria 2, TUIC v5, and zero-copy routing.
</p>

<p align="center">
  <a href="https://github.com/ZethRise/Zurvan"><img src="https://img.shields.io/badge/version-v0.1.0-e17055?style=for-the-badge&logo=rust" alt="Version v0.1.0"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-Edition%202024-000000?style=for-the-badge&logo=rust" alt="Rust Edition 2024"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/unsafe-forbid%20(core)-00b894?style=for-the-badge" alt="Memory Safe"></a>
  <a href="benchmarks/README.md"><img src="https://img.shields.io/badge/relay-6.43%20GiB%2Fs-0984e3?style=for-the-badge" alt="6.43 GiB/s Relay"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-6c5ce7?style=for-the-badge" alt="MIT / Apache-2.0 License"></a>
</p>

> **v0.1.0** — Zurvan is a next-generation proxy core engineered from scratch in Rust to deliver predictable low RSS memory, zero-allocation steady-state relaying, zero-leak long-running stability, and modern censorship resilience.

## What Zurvan does

Zurvan unifies client, gateway, and server proxying in a single memory-safe binary. It combines a thread-local zero-allocation relay engine with Linux kernel offloads (`splice`, kTLS, `io_uring`), memory-mapped zero-copy `.zrs` rule-sets, browser-accurate TLS/H2 fingerprint impersonation, and wait-free `arc-swap` hot reloads.

```text
Clients / TUN / TPROXY / SOCKS5 / HTTP / Mixed
                     │
                     ▼
     Sniffer (TLS / QUIC Initial / HTTP / DNS)
                     │
                     ▼
    Zero-Copy Router (mmap .zrs + Prefix/Domain Tries)
                     │
                     ▼
   Outbound Groups (Selector / URLTest / Fallback / LB)
                     │
                     ▼
  Protocols & Transports (VLESS+REALITY / XHTTP / Hy2 / TUIC / WG)
                     │
                     ▼
    Zero-Alloc Slab Relay & Linux splice(2) Fast Path
```

## Highlights

- **Zero-Allocation Data Plane**: Thread-local bounded slab buffer pool (`4–64 KiB`, `34.1 ns` acquire/release), stack-pinned bidirectional relay (`3.41 GiB/s` loopback with `0` steady-state heap allocations), and Linux `splice(2)` / kTLS / `io_uring` offload support.
- **Post-Quantum & Anti-DPI TLS**: `rustls` + `aws-lc-rs` with `X25519MLKEM768` default, ECH, browser-accurate JA3/JA4/Akamai H2 profiles (`Chrome`, `Firefox`, `Safari`, `Edge`, `Randomized`), and probe-proof **REALITY** with transparent camouflage fallback.
- **Complete Protocol Matrix**:
  - **TCP & CDN**: VLESS v0 + `xtls-rprx-vision` + `mlkem768x25519plus`, anti-leak XHTTP (bounded reorder buffers + adaptive padding), AnyTLS, Trojan, Shadowsocks 2022 (SIP022/023), WebSocket (0-RTT Early Data), HTTPUpgrade, gRPC, Mux, SOCKS5, HTTP/1.1, and Mixed.
  - **UDP, QUIC & VPN**: `quinn` QUIC with UDP GSO/GRO, Brutal congestion control, and live connection migration; Hysteria 2 (Salamander + port hopping); TUIC v5 (0-RTT TLS exporter); WireGuard / Cloudflare WARP / AmneziaWG; and FinalMask TCP ClientHello fragmentation + UDP wire masking.
- **Sub-Microsecond Routing & DNS**: Zero-copy memory-mapped `.zrs` rule-sets (`rkyv` + `bytecheck`, `19.3 ns` IP lookup across 50k CIDRs), RFC 9001 QUIC Initial SNI sniffer (`1.19 µs`), DoH/UDP/TCP DNS router with `moka` SWR cache, and lock-free persistent FakeIP pool.
- **TUN, TPROXY & Zero-Downtime Reloads**: Cross-platform userspace TUN stack with RAII route rollback, Linux `TPROXY`/`REDIRECT` + auto-`nftables`, outbound `detour` chaining, circuit breakers, and `arc-swap` transactional hot reload (`SIGHUP`) with 0 dropped active sessions.
- **Control Plane, Mobile FFI & Embedded**: Clash-compatible REST/WebSocket API, zero-restart user/billing API, Prometheus `/metrics`, `zurvan-ffi` C ABI (`--features mobile` tuned for iOS 50 MB ceiling), and `zurvan-lite` embedded builds.

## Quick start

### Requirements

- Rust `1.90+` (workspace uses Rust Edition 2024; `rust-toolchain.toml` pins the exact toolchain)
- Linux, macOS, or Windows (`splice`, `TPROXY`, and `io_uring` offloads activate automatically on Linux)

### Build

```bash
# Full release binary (fat LTO, stripped, mimalloc allocator)
cargo build --release -p zurvan-cli

# Minimal embedded / OpenWrt binary (size-optimized, without API server)
cargo build --profile embedded -p zurvan-cli --no-default-features --features lite
```

### Everyday CLI commands

```bash
# Inspect host kernel capabilities (splice, kTLS, io_uring, BBR, TUN, IPv6, HW crypto)
./target/release/zurvan doctor

# Generate credentials (UUID, X25519, WireGuard, REALITY shortId, ML-KEM-768, SS-2022 PSK)
./target/release/zurvan keygen

# Validate a TOML, JSON, or YAML configuration with secret redaction
./target/release/zurvan check -c config.toml --dump-redacted

# Convert an existing Xray-core or sing-box JSON config into canonical Zurvan TOML
./target/release/zurvan convert -i xray.json -o zurvan.toml

# Compile plain CIDR/domain lists or sing-box JSON rule-sets into zero-copy .zrs archives
./target/release/zurvan compile-rules -i geosite.json -o geosite.zrs

# Probe a REALITY camouflage target for TLS 1.3, H2, and key-exchange parity
./target/release/zurvan reality-check www.example.com:443
```

### Minimal configuration (`config.toml`)

```toml
[log]
level = "info"
format = "pretty"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 1080
sniff = true

[[outbounds]]
tag = "proxy"
type = "vless"
server = "edge.example.com"
server_port = 443
uuid = "550e8400-e29b-41d4-a716-446655440000"
flow = "xtls-rprx-vision"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "proxy"

[[route.rules]]
ip_cidr = ["10.0.0.0/8", "192.168.0.0/16"]
outbound = "direct"
```

## Benchmarks

### Head-to-head vs. Xray-core & sing-box

Measured on the same Linux `x86_64` host (SOCKS5 → Direct loopback, 7-run medians for lifecycle/memory and 100-connection bursts, 512 MiB single-stream, 1 GiB 8-stream concurrent):

| Metric | **Zurvan `0.1.0`** (Rust) | **Xray `26.12.1`** (Go 1.27) | **sing-box `1.14.7`** (Go 1.26) |
| --- | ---: | ---: | ---: |
| **Binary size** | **12.72 MiB** | 34.44 MiB (2.7×) | 78.09 MiB (6.1×) |
| **Cold startup** (spawn → SOCKS5 ready) | **5.19 ms** | 18.56 ms (3.6× slower) | 50.98 ms (9.8× slower) |
| **Graceful exit** (`SIGINT` → clean exit) | **3.22 ms** | 3.25 ms | 7.33 ms (2.3× slower) |
| **Idle memory (RSS)** | **17.27 MiB** | 31.79 MiB (1.8×) | 59.00 MiB (3.4×) |
| **Peak memory under load** (1 GiB + 100 conns) | **25.85 MiB** | 39.76 MiB (1.5×) | 64.31 MiB (2.5×) |
| **Connection + 64B echo latency (median)** | **0.43 ms** | 1.02 ms | 1.08 ms |
| **Connection + 64B echo latency (p99)** | **1.04 ms** | 5.90 ms (5.7× worse) | 1.77 ms |
| **Single-stream throughput (512 MiB)** | **7,992.7 MiB/s** | 451.1 MiB/s (17.7× slower) | 7,342.3 MiB/s |
| **8-stream concurrent throughput (1 GiB)** | **20,957.5 MiB/s** | 895.1 MiB/s (23.4× slower) | 19,401.2 MiB/s |
| **100 concurrent conns (64 KiB echo, 7-run med)** | **19.19 ms** | 23.05 ms | 21.26 ms |
| **Encrypted SS-2022 AES-256-GCM (single-stream)** | 1,348.0 MiB/s | 223.6 MiB/s (6.0× slower) | **1,861.0 MiB/s** |
| **Encrypted SS-2022 AES-256-GCM (4-stream)** | 3,598.8 MiB/s | 443.7 MiB/s (8.1× slower) | **4,168.6 MiB/s** |

> *Test environment: Linux `x86_64`, 12 CPU cores, 16 GB DDR5 RAM (`sing-box` tested with its standard full-feature release build). Absolute numbers will vary depending on CPU, memory, OS, and workload (e.g., encrypted vs. direct forwarding), though the relative footprint, startup, and concurrency advantages carry across hardware.*

### Internal Criterion micro-benchmarks

Recorded Criterion baselines on Linux `x86_64` (see [benchmarks/README.md](benchmarks/README.md) for reproduction commands):

| Workload | Measured | Notes |
| --- | --- | --- |
| Slab buffer acquire/release (`4 KiB` / `64 KiB`) | **24.3 ns / 20.1 ns** | Thread-local bounded pool |
| Duplex pooled relay (`4 MiB`) | **6.43 GiB/s (~55.2 Gbps)** | **0 heap allocations** in steady state |
| TLS ClientHello SNI sniff | **36.4 ns** | Handles fragmented records |
| QUIC v1 Initial decrypt + SNI | **1.18 µs** | Full RFC 9001 header/payload protection |
| `.zrs` mmap 50k IP lookup | **19.4 ns** | Zero-copy `rkyv` + `bytecheck` |
| Full router 50k `.zrs` lookup | **60.0 ns** | Sub-microsecond policy evaluation |
| 50,000 abrupt session cancels | **0 leaks** | Exact `0` active gauges & user buckets |

## Migration from Xray-core & sing-box

Zurvan ships with built-in importers and share URI codecs (`vless://`, `hy2://`, `tuic://`, `ss://`, `trojan://`, `anytls://`, plus Base64 subscriptions):

| Feature | Xray-core / sing-box | Zurvan |
| --- | --- | --- |
| Config format | JSON | **TOML / JSON / YAML** |
| Rule-sets | JSON / `.srs` / `.dat` | Zero-copy mmap **`.zrs`** (`compile-rules`) |
| Config import | — | `zurvan convert -i <file> --from auto` |
| Hot reload | Restart / partial | Wait-free **`arc-swap`** (`SIGHUP`, 0 drops) |
| Post-quantum TLS | Optional | **`X25519MLKEM768`** default |
| Memory safety | Go GC | **Rust** (`forbid(unsafe_code)` core) |

## Project layout

```text
crates/zurvan-common/     Core traits, cancellation tree, connection tracker, slab pool, relay
crates/zurvan-config/     TOML/JSON/YAML schema, validator, SecretString, compat & share URIs
crates/zurvan-net/        Socket factory, Happy Eyeballs v2, splice/kTLS/io_uring, TPROXY/REDIRECT
crates/zurvan-crypto/     AEAD, X25519, ML-KEM-768, BLAKE3, replay filter, HW caps
crates/zurvan-tls/        rustls/aws-lc-rs PQC TLS, ECH, JA3/JA4/H2 profiles, REALITY
crates/zurvan-dns/        DNS router, moka SWR cache, EDNS0 ECS, persistent FakeIP pool
crates/zurvan-route/      Protocol sniffer, trie router, zero-copy mmap .zrs rule-sets
crates/zurvan-transport/  XHTTP, WebSocket, HTTPUpgrade, gRPC, Mux, QUIC/Brutal, FinalMask
crates/zurvan-proto/      VLESS/Vision/PQ, AnyTLS, Trojan, SS-2022, Hy2, TUIC v5, WG/AWG, Mixed
crates/zurvan-tun/        Cross-platform TUN abstraction, userspace L3->L4 stack, RAII routes
crates/zurvan-core/       Outbound chaining/groups/circuit breakers, hot reload, anti-DoS
crates/zurvan-api/        Control plane user/billing API, Clash REST/WS API, Prometheus /metrics
crates/zurvan-ffi/        C ABI & mobile SDK (cdylib/staticlib, --features mobile, zurvan.h)
crates/zurvan-cli/        Unified zurvan CLI binary (full & lite profiles)
benchmarks/               Criterion baseline docs and reproduction commands
logo/                     Code-generated 2D/3D SVG & PNG brand assets, lockups, and backgrounds
packaging/                Hardened systemd service unit
scripts/                  Linux tc netem chaos lab and 72h soak monitor
tests/interop/            Docker Compose cross-core interoperability lab
```

## Security

Do not report security-sensitive issues or vulnerabilities in public issues. Read [SECURITY.md](SECURITY.md) and send private reports to `ZethRise@proton.me`.

## License

Zurvan is dual-licensed under the **MIT** or **Apache-2.0** license (see [Cargo.toml](Cargo.toml)).

## Credits

- Built and maintained by [ZethRise](https://github.com/ZethRise).
