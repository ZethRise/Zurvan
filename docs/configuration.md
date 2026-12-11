# Configuration Reference

Zurvan natively loads **TOML** (canonical), **JSON**, and **YAML** configurations. Schema parsing uses strict validation (`deny_unknown_fields`) so typos fail fast during `zurvan check`.

---

## Top-Level Sections

```toml
[log]           # Logging level, format, file output, timestamps
[dns]           # Split-DNS servers, rules, cache, FakeIP
[[inbounds]]    # Listener definitions (proxy, VPN, TUN, TPROXY, DNS tunnel)
[[outbounds]]   # Upstream protocols, groups (selector/urltest/fallback/lb), direct, block
[route]         # Routing rules, sub-rules, .zrs/.srs rule-sets, final outbound
[api]           # Control Plane / Clash REST, gRPC, Prometheus metrics, auth secret
[reverse]       # Reverse proxy bridges and portals
[policy]        # Connection and buffer policy limits
[[services]]    # Background services (NTP sync, systemd-resolved, SSM)
[experimental]  # Offloads (splice, kTLS, io_uring), timeouts, cache_file, v2ray_api
```

---

## `[log]`

```toml
[log]
level = "info"       # trace | debug | info | warn | error
format = "pretty"    # pretty | compact | json
output = "/var/log/zurvan.log" # optional file path (omitted = stdout)
timestamp = true
```

---

## `[[inbounds]]`

Every inbound shares common listener fields plus a `type`-tagged protocol block:

```toml
[[inbounds]]
tag = "vless-reality"
type = "vless"
listen = "0.0.0.0"
listen_port = 443
sniff = true
sniff_override_destination = true

[inbounds.sockopt]
tcp_fast_open = true
tcp_keep_alive_idle = 300
reuse_port = true
tcp_mptcp = false
tcp_congestion = "bbr"
accept_proxy_protocol = false
mark = 255

[[inbounds.fallbacks]]
dest = "127.0.0.1:8080"
xver = 1
```

### Common Inbound Fields

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `tag` | `string` | required | Unique identifier used in routing rules and stats |
| `type` | `string` | required | Protocol type (e.g. `mixed`, `socks`, `http`, `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard`, `dns-tunnel`, `tun`, `tproxy`, `redirect`) |
| `listen` | `string` | `"127.0.0.1"` | Bind IPv4 or IPv6 address |
| `listen_port` | `u16` | `0` | Bind TCP/UDP port |
| `sniff` | `bool` | `false` | Enable multi-protocol destination sniffing |
| `sniff_override_destination` | `bool` | `false` | Replace connection destination with sniffed SNI/Host |
| `sockopt` | `object` | none | TCP fast open, keepalive, `SO_MARK`, `TPROXY`, `SO_REUSEPORT`, MPTCP, congestion control |
| `finalmask` | `object` | none | Inbound wire masking configuration |
| `fallbacks` | `array` | `[]` | Fallback destinations matched by `name`, `alpn`, or `path` with optional PROXY protocol `xver` |

---

## `[[outbounds]]`

Every outbound has a unique `tag`, a `type`, and protocol-specific fields. Outbounds can chain through another outbound using `detour = "<outbound-tag>"`.

```toml
[[outbounds]]
tag = "edge-eu"
type = "vless"
server = "eu.example.com"
server_port = 443
uuid = "550e8400-e29b-41d4-a716-446655440000"
flow = "xtls-rprx-vision"

[[outbounds]]
tag = "auto"
type = "urltest"
outbounds = ["edge-eu", "edge-us"]
interval = "5m"
tolerance = 50

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"
```

---

## `[api]`

```toml
[api]
rest_listen = "127.0.0.1:9090"      # Control Plane + Clash REST + /metrics
metrics_listen = "127.0.0.1:9090"   # Optional alias if rest_listen is omitted
grpc_listen = "127.0.0.1:10085"     # V2Ray-compatible gRPC API
secret = "change-me-strong-token"   # Optional Bearer token (constant-time verified)
```

---

## `[[services]]`

```toml
[[services]]
type = "ntp"
server = "time.cloudflare.com"
server_port = 123
interval_secs = 1800

[[services]]
type = "resolved"
interface = "zurvan0"
dns_servers = ["1.1.1.1"]
domains = ["~."]
```

---

## `[experimental]`

```toml
[experimental]
splice = true                   # Linux zero-copy splice(2) fast path
ktls = false                    # Linux kernel TLS offload
io_uring = false                # Linux io_uring async I/O offload
max_connections = 10000         # Global active session cap
max_connections_per_user = 64   # Per-user concurrent session cap
handshake_timeout_secs = 15
idle_timeout_secs = 300
half_close_timeout_secs = 10

[experimental.cache_file]
enabled = true
path = "zurvan-cache.json"
store_selected = true           # Persist selector group choices across restarts

[experimental.v2ray_api]
listen = "127.0.0.1:10085"
services = ["StatsService", "HandlerService", "RoutingService", "LoggerService"]
```

---

## Secret Redaction & Hot Reload

- Sensitive fields (`uuid`, `password`, `private_key`, `decryption`, `secret`, `token`, `mkey`) are wrapped in `SecretString` and automatically masked in `zurvan check --dump-redacted` and debug logs.
- Hot-reload an updated config without dropping live sessions:
  - Send `SIGHUP` to the `zurvan` process, or
  - Call `POST /api/v1/reload` with the full TOML/JSON config body.
