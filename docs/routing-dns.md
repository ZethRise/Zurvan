# Routing & Split-DNS

Zurvan combines a zero-copy memory-mapped routing engine (`zurvan-route`) with a multi-protocol Split-DNS and FakeIP resolver (`zurvan-dns`).

---

## Zero-Copy `.zrs` Rule-Sets

Compiled `.zrs` archives store domain tries and IP CIDR radix trees using `rkyv` + `bytecheck` so Zurvan can `mmap` rule-sets directly with near-zero startup time and minimal RSS memory.

```bash
# Compile JSON, CIDR/domain lists, Xray .dat, or sing-box .srs into .zrs
zurvan compile-rules -i geosite.srs -o geosite.zrs

# Download and compile remote geodata in one step
zurvan geodata "https://example.com/geoip.srs" -o geoip.zrs
```

Remote rule-sets can also auto-refresh on an interval directly inside `[route]`.

---

## Routing Rules & Matchers

```toml
[route]
final = "proxy"
auto_detect_interface = true

[[route.rule_sets]]
tag = "geosite-private"
type = "local"
path = "geosite-private.zrs"

[[route.rules]]
protocol = ["dns"]
outbound = "dns-out"

[[route.rules]]
process_name = ["curl", "git"]
outbound = "direct"

[[route.rules]]
domain_suffix = [".lan", ".local"]
ip_cidr = ["10.0.0.0/8", "192.168.0.0/16"]
outbound = "direct"

[[route.rules]]
rule_set = ["geosite-private"]
outbound = "direct"
```

### Supported Rule Matchers

| Matcher | Description |
| :--- | :--- |
| `inbound` | Inbound listener tag(s) |
| `network` | `tcp` or `udp` |
| `protocol` | Sniffed protocol: `tls`, `quic`, `http`, `dns`, `ssh`, `rdp`, `stun`, `dtls`, `bittorrent` |
| `domain`, `domain_suffix`, `domain_keyword` | Exact, suffix trie, or Aho-Corasick keyword domain match |
| `ip_cidr`, `source_ip_cidr` | Destination or source IPv4/IPv6 CIDR prefix trie |
| `port`, `source_port`, `port_range` | Exact port or `start:end` range |
| `user` | Authenticated inbound username / client ID |
| `process_name`, `process_uid` | Cross-platform originating application lookup |
| `wifi_ssid`, `wifi_bssid` | Active Wi-Fi network matching |
| `rule_set` | Local or remote `.zrs` / `.srs` / `.dat` / Clash YAML rule-sets |

---

## Outbound Groups & Chaining

- **`selector`**: Manually switchable outbound group (controlled via `PUT /proxies/{group}` and persisted via `cache_file`).
- **`urltest`**: Periodically measures real HTTP 204 latency and selects the fastest healthy outbound within `tolerance`.
- **`fallback`**: Picks the first healthy outbound in priority order with circuit breakers.
- **`loadbalance`**: Distributes flows across healthy members.
- **`detour`**: Any outbound can tunnel through another outbound (`detour = "hop-outbound"`).

---

## Split-DNS & FakeIP (`[dns]`)

Zurvan's DNS engine supports **UDP**, **TCP**, **DoH** (`https://`), **DoT** (`tls://`), **DoQ** (`quic://`), and **DoH3** (`h3://`) upstreams, per-server `detour` routing, `moka` stale-while-revalidate caching, EDNS0 Client Subnet (`client_subnet`), and persistent **FakeIP**.

```toml
[dns]
final = "remote-doh"
strategy = "prefer_ipv4"
cache_capacity = 4096

[[dns.servers]]
tag = "local-dns"
address = "udp://1.1.1.1:53"
detour = "direct"

[[dns.servers]]
tag = "remote-doh"
address = "https://dns.google/dns-query"
detour = "proxy"
client_subnet = "1.1.1.0/24"

[[dns.rules]]
domain_suffix = [".local", ".lan"]
server = "local-dns"

[dns.fakeip]
enabled = true
inet4_range = "198.18.0.0/15"
inet6_range = "fc00::/18"
```
