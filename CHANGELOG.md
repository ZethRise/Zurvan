# Changelog

All notable changes to Zurvan are documented in this file.

## [0.1.0] - 2026-12-05

Initial complete implementation of the Zurvan proxy core across all 8 architectural epochs:

- **Core Foundation:** 14-crate Rust 2024 workspace, strict Clippy lints, `mimalloc`/`jemalloc` allocator gates, TOML/JSON/YAML config engine with secret redaction, structured cancellation tree, sharded `ConnectionTracker`, thread-local slab buffer pool, and zero-allocation bidirectional relay.
- **Networking, DNS & Routing:** Happy Eyeballs v2, SOCKS5/HTTP/Mixed inbounds, Direct/Block outbounds, DoH/UDP/TCP/FakeIP DNS engine with `moka` SWR cache, TLS/QUIC/HTTP/BitTorrent/DNS protocol sniffer, and zero-copy mmap `.zrs` rule-set router + `zurvan compile-rules`.
- **Crypto, PQC TLS & Offload:** AEAD, X25519, NIST FIPS 203 ML-KEM-768 hybrid KEX, `rustls`/`aws-lc-rs` `X25519MLKEM768` + ECH, browser JA3/JA4/H2 profiles, REALITY + `zurvan reality-check`, and Linux `splice(2)` / kTLS / `io_uring` offload.
- **Protocols & Transports:** VLESS v0 + `mlkem768x25519plus` + `xtls-rprx-vision`, anti-leak XHTTP, WebSocket (0-RTT), HTTPUpgrade, gRPC, Mux, AnyTLS, Trojan, Shadowsocks 2022 (SIP022/023), `quinn` QUIC + Brutal CC + migration, Hysteria 2 + Salamander + port hopping, TUIC v5, WireGuard/WARP/AmneziaWG, and FinalMask.
- **TUN, TPROXY, Orchestration & Compat:** Userspace TUN engine + RAII route rollback, Linux `TPROXY`/`REDIRECT` + auto-`nftables`, outbound chaining/groups/circuit breakers, `arc-swap` zero-downtime hot reload, and `zurvan convert` (Xray-core/sing-box) + share URI codecs.
- **Control Plane, FFI, Embedded & Verification:** Clash REST/WebSocket API, zero-restart user/billing API, Prometheus `/metrics`, `zurvan doctor` & `zurvan keygen`, anti-DoS & systemd sandboxing, C ABI / mobile FFI (`zurvan-ffi`), `zurvan-lite` embedded profile, interop/DPI/fuzz/soak suites, and release packaging.
