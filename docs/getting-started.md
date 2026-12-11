# Getting Started

**Zurvan** is a clean-slate, memory-safe, cross-platform universal proxy core written in **Rust (Edition 2024)** for **Linux, Windows, macOS, and Android**.

---

## Requirements

| Platform | Requirements |
| :--- | :--- |
| **Linux** (`amd64` / `arm64`) | Static musl binary has zero runtime dependencies; Linux 5.10+ recommended for `splice(2)`, `kTLS`, `TPROXY`, and `io_uring` offloads |
| **Windows** (`amd64` / `arm64`) | Windows 10/11; signed `wintun.dll` alongside `zurvan.exe` + elevated PowerShell for `--tun` |
| **macOS** (`arm64` / `amd64`) | macOS 12+; uses native Darwin `utun` (no kext required; `sudo` needed for `--tun`) |
| **Android** (`arm64-v8a` / `armeabi-v7a`) | Android 7.0+ (API 24+); zero-root `VpnService` FD handoff via `libzurvan_ffi.so` or standalone `zurvan` binary |
| **Building from Source** | Rust `1.90+`, CMake (`aws-lc-rs`), plus `musl-tools` (Linux static), `nasm` (Windows x64), or Android NDK (Android) |

---

## Download Prebuilt Releases

Download the archive for your platform from [GitHub Releases](https://github.com/ZethRise/Zurvan/releases) and verify its checksum:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

| Archive | Target | Contents |
| :--- | :--- | :--- |
| `zurvan-linux-amd64.tar.gz` | `x86_64-unknown-linux-musl` | `zurvan` |
| `zurvan-linux-arm64.tar.gz` | `aarch64-unknown-linux-musl` | `zurvan` |
| `zurvan-windows-amd64.zip` | `x86_64-pc-windows-msvc` | `zurvan.exe` |
| `zurvan-windows-arm64.zip` | `aarch64-pc-windows-msvc` | `zurvan.exe` |
| `zurvan-android-arm64-v8a.tar.gz` | `aarch64-linux-android` | `zurvan`, `libzurvan_ffi.so` |
| `zurvan-android-armeabi-v7a.tar.gz` | `armv7-linux-androideabi` | `zurvan`, `libzurvan_ffi.so` |

---

## Build From Source

```bash
git clone https://github.com/ZethRise/Zurvan.git
cd Zurvan

# Full release binary (fat LTO, stripped, mimalloc allocator)
cargo build --release -p zurvan-cli

# Minimal embedded / OpenWrt binary (without API server)
cargo build --profile embedded -p zurvan-cli --no-default-features --features lite

# Linux with jemalloc instead of mimalloc
cargo build --release -p zurvan-cli --no-default-features --features jemalloc,full
```

---

## Quick Start Examples

### 1. Run Directly From a Share URI

```bash
# Local Mixed SOCKS5 + HTTP proxy on 127.0.0.1:1080
zurvan run --uri "vless://uuid@edge.example.com:443?security=reality&sni=www.example.com&pbk=...&sid=...&flow=xtls-rprx-vision#edge"

# Enable OS System Proxy automatically (restored on exit)
zurvan run --uri "vless://..." --system-proxy

# Full-system TUN mode with FakeIP Split-DNS
sudo zurvan run --uri "vless://..." --tun --fakeip
```

### 2. Run From a Configuration File

Create `config.toml`:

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
ip_cidr = ["10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8"]
outbound = "direct"
```

Validate and start:

```bash
zurvan check -c config.toml --dump-redacted
zurvan run -c config.toml
```

### 3. Migrate From Xray-core or sing-box

```bash
zurvan convert -i xray.json -o zurvan.toml --from auto --to toml
zurvan check -c zurvan.toml
```

### 4. Host Diagnostics & Key Generation

```bash
# Check kernel offloads, TUN, System Proxy, IPv6, and hardware crypto
zurvan doctor

# Generate UUID, X25519, REALITY, ML-KEM-768, SS-2022, and DNSTT keys
zurvan keygen
```
