# Zurvan Benchmarks & Performance Baselines (`v0.1.0`)

Reproducible Criterion micro-benchmarks and steady-state allocation verifications.

## Running Benchmarks

```bash
# Buffer slab pool & zero-allocation bidirectional relay
cargo bench -p zurvan-common --bench relay_bench

# TLS/QUIC sniffer & zero-copy mmap .zrs 50k rule-set router
cargo bench -p zurvan-route --bench route_bench

# Verify exact 0 heap allocations on steady-state 4 MiB relay
cargo test -p zurvan-common --test zero_alloc_relay
```

## Recorded Workspace Baselines (Linux x86_64)

| Benchmark | Measured Result | Target |
| :--- | :--- | :--- |
| `slab_pool/acquire_release_4k` | **34.1 ns** | `< 100 ns` |
| `pooled_relay/duplex_4mib_adaptive` | **3.41 GiB/s (~29.3 Gbps)** | `> 10 Gbps` |
| Steady-state 4 MiB relay heap allocations | **0 allocations** | `0` |
| `sniffer/tls_client_hello_sni` | **35.3 ns** | `< 1 µs` |
| `sniffer/quic_v1_initial_sni` (RFC 9001 decrypt + SNI) | **1.19 µs** | `< 5 µs` |
| `routing/zrs_50k_ip_lookup` (mmap `.zrs`) | **19.3 ns** | `< 100 ns` |
| `routing/zrs_50k_domain_lookup` (mmap `.zrs`) | **344.9 ns** | `< 1 µs` |
| `routing/router_zrs_50k_lookup` | **63.6 ns** | `< 500 ns` |
| 50,000 abruptly aborted/cancelled sessions leak check | **0 leaked entries/buckets** (~0.23s) | `0` |
| 100 consecutive zero-downtime hot reloads | **0 dropped active sessions** | `0` |
| Release binary size (`cargo build --release`) | **~2.4 MB** (stripped, fat LTO) | `< 12 MB` |
