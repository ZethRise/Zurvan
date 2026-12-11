# CLI Reference

The `zurvan` binary provides 13 subcommands covering runtime execution, config validation, format migration, rule-set compilation, latency testing, key generation, and diagnostics.

---

## `zurvan run`

Start the proxy core from a configuration file or a single share URI.

```bash
zurvan run -c config.toml [OPTIONS]
zurvan run --uri "<share-uri>" [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | — | Path to TOML, JSON, or YAML config file (conflicts with `--uri`) |
| `--uri <URI>` | — | Quick-run from a single share URI (`vless://`, `hy2://`, `tuic://`, `ss://`, `trojan://`, `dnst://`, etc.) |
| `--relay <URI>` | — | Optional chained relay/hop outbound URI when using `--uri` |
| `--listen <ADDR>` | `127.0.0.1:1080` | Local Mixed SOCKS5/HTTP listen address for `--uri` mode |
| `--system-proxy` | `false` | Configure OS System Proxy on start and restore automatically on exit |
| `--tun` | `false` | Enable native full-system TUN mode |
| `--tun-name <NAME>` | `zurvan0` | TUN interface name |
| `--tproxy` | `false` | Enable Linux transparent proxy (`TPROXY`) mode |
| `--tproxy-port <PORT>` | `12345` | Linux `TPROXY` listener port |
| `--fragment [SPEC]` | `auto` | Enable TLS ClientHello fragmentation (e.g. `--fragment` or `--fragment 10-30,5-15`) |
| `--ff [MODE]` | `oob` | Enable fast-forward / out-of-band DPI evasion mode |
| `--dial-mode <MODE>` | — | Override outbound dialer strategy (`default`, `happy-eyeballs`, etc.) |
| `--fakeip` | `false` | Enable FakeIP Split-DNS (recommended with `--tun`) |
| `--format <FMT>` | auto | Force config format: `toml`, `json`, or `yaml` |
| `--log-level <LVL>` | `info` | Override log verbosity: `trace`, `debug`, `info`, `warn`, `error` |

Send `SIGHUP` (Linux/macOS) to hot-reload `-c <PATH>` with zero dropped active sessions.

---

## `zurvan check`

Parse and validate a configuration file without starting listeners.

```bash
zurvan check -c config.toml [--format toml|json|yaml] [--dump-redacted]
```

- `--dump-redacted` prints the normalized configuration with all `SecretString` values (UUIDs, passwords, private keys, API secrets) replaced by `***`.

---

## `zurvan compile-rules` & `zurvan decompile-rules`

Compile JSON, CIDR/domain lists, Xray `.dat`, or sing-box `.srs` rule-sets into zero-copy memory-mapped `.zrs` archives, or decompile `.zrs` back to JSON.

```bash
zurvan compile-rules -i geosite.json -o geosite.zrs
zurvan decompile-rules -i geosite.zrs -o geosite.json
```

---

## `zurvan convert`

Convert existing Xray-core or sing-box JSON configurations into canonical Zurvan TOML/JSON/YAML.

```bash
zurvan convert -i xray.json -o zurvan.toml [--from auto|sing-box|xray] [--to toml|json|yaml]
```

---

## `zurvan ping`

Measure TCP connect latency (`tcp`), end-to-end HTTP 204 proxy delay (`real`), or both (`both`) across a config, a single URI, or a subscription file.

```bash
zurvan ping -c config.toml --mode both
zurvan ping --uri "vless://..." --mode real --timeout 5000 --count 3
zurvan ping --sub subscription.txt --concurrency 16 --json
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | — | Test all outbounds defined in a config file |
| `--uri <URI>` | — | Test a single share URI |
| `--sub <PATH>` | — | Test all URIs in a local Base64 or plain-text subscription file |
| `--mode <MODE>` | `both` | `both`, `tcp`, or `real` (end-to-end HTTP 204 through proxy) |
| `--url <URL>` | default 204 URL | Target URL for `real` delay checks |
| `--timeout <MS>` | `5000` | Per-probe timeout in milliseconds |
| `--count <N>` | `1` | Number of probes per outbound |
| `--concurrency <N>` | `16` | Maximum parallel probes |
| `--json` | `false` | Emit machine-readable JSON results |

---

## `zurvan sub`

Fetch a remote subscription URL and generate a ready-to-run Zurvan TOML configuration.

```bash
zurvan sub "https://panel.example.com/sub/<token>" -o config.toml --listen 127.0.0.1:1080 --timeout 10000
```

---

## `zurvan geodata`

Download remote GeoIP / GeoSite data and compile it directly to a `.zrs` archive.

```bash
zurvan geodata "https://example.com/geosite-ir.srs" -o geosite-ir.zrs --timeout 15000
```

---

## `zurvan reality-check`

Probe a candidate REALITY camouflage target for TLS 1.3, HTTP/2 ALPN, X25519/ML-KEM support, and certificate validity.

```bash
zurvan reality-check www.example.com:443
```

---

## `zurvan keygen`

Generate cryptographically secure credentials using `aws-lc-rs` / OS CSPRNG.

```bash
zurvan keygen [KIND]
```

| Kind | Output |
| :--- | :--- |
| `all` *(default)* | Generates UUID, X25519, REALITY, ML-KEM-768, VLESS encryption, SS-2022 PSK, and DNSTT keys |
| `uuid` | Random UUID v4 |
| `x25519` | X25519 private/public keypair (WireGuard / REALITY) |
| `reality` | X25519 keypair + random hex `short_id` |
| `mlkem768` | Post-quantum ML-KEM-768 keypair |
| `vlessenc` | VLESS `mlkem768x25519plus` server `decryption` + client `encryption` strings |
| `ss2022` | Base64 PSKs for `2022-blake3-aes-128-gcm` (16B) and `2022-blake3-aes-256-gcm` (32B) |
| `dnstt` | Noise Curve25519 keypair for DNSTT / VayDNS / NoizDNS tunnels |

---

## `zurvan dns-probe`

Benchmark and verify DNS resolvers for DNS tunnel reachability (`TXT` / `NULL` / latency).

```bash
zurvan dns-probe t.example.com --resolvers "1.1.1.1:53,8.8.8.8:53,9.9.9.9:53" --timeout-ms 3000
```

---

## `zurvan doctor` & `zurvan version`

- `zurvan doctor` inspects OS capabilities: Linux `splice`/`kTLS`/`io_uring`/BBR, Windows Wintun/UAC/WinINet, macOS `utun`/System Proxy, Android `VpnService`, IPv6, and CPU hardware crypto (AES-NI / SHA-NI / AVX2 / ARMv8 Crypto).
- `zurvan version` prints version, target triple, and active allocator (`mimalloc`, `tikv-jemallocator`, or `system`).
