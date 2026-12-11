# Protocols & Share URIs

Zurvan implements both **inbound** (server/local) and **outbound** (client/upstream) protocol engines in pure Rust.

---

## Protocol Matrix

| Protocol | Inbound | Outbound | Notes |
| :--- | :---: | :---: | :--- |
| **VLESS** | Yes | Yes | `xtls-rprx-vision`, `mlkem768x25519plus` 0-RTT PQ encryption, XUDP GlobalID, REALITY, all stream transports |
| **VMess AEAD** | Yes | Yes | Full AEAD framing with Shake128 length masking; TLS/WS/gRPC/HTTPUpgrade |
| **Trojan** | Yes | Yes | SHA-224 credential header, TLS/REALITY, UDP relay, fallback support |
| **Shadowsocks & SS-2022** | Yes | Yes | Legacy AEAD + SIP022/SIP023 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`), multi-user EIH |
| **AnyTLS** | Yes | Yes | Padding-aware TLS proxy protocol |
| **ShadowTLS v3** | Yes | Yes | TLS 1.3 handshake camouflage wrapping inner proxy traffic |
| **Hysteria 2** | Yes | Yes | QUIC + Brutal congestion control, BLAKE2b Salamander obfuscation, UDP port hopping |
| **Hysteria 1** | — | Yes | Legacy Hysteria v1 outbound compatibility |
| **TUIC v5** | Yes | Yes | QUIC + 0-RTT TLS exporter authentication, native/QUIC UDP relay modes |
| **WireGuard / AmneziaWG** | Yes | Yes | Userspace Noise_IKpsk2 VPN, Cloudflare WARP, AmneziaWG obfuscation parameters |
| **DNS Tunnels** | Yes | Yes | Multi-user **DNSTT**, **VayDNS**, **NoizDNS**, **SlipStream** (QUIC over DNS), **MasterDNS**, **Iodine** |
| **MASQUE** | — | Yes | HTTP/3 `CONNECT-UDP` / `CONNECT-IP` (RFC 9298 / 9484) |
| **NaiveProxy** | — | Yes | Chromium-like HTTP/2 & HTTP/3 CONNECT padding |
| **Mieru** | — | Yes | Multi-port TCP/UDP stream obfuscation |
| **SSH** | — | Yes | Pure-Rust `russh` direct-tcpip tunneling (Ed25519 / RSA / ECDSA / password) |
| **Tailscale / Tor** | — | Yes | Tailscale DERP/WireGuard & Tor integration |
| **SOCKS5 / HTTP / Mixed** | Yes | Yes | Local/authenticated TCP + UDP (`SOCKS5 ASSOCIATE`), auto-detecting `mixed` listener |
| **Reverse / Redirect / TPROXY** | Yes | — | Reverse proxy bridges/portals and transparent Linux packet redirection |

---

## Multi-User DNS Tunnel Inbounds

Zurvan natively serves all 6 DNS tunnel protocols via `type = "dns-tunnel"` with dynamic multi-user token authentication:

```toml
[[inbounds]]
tag = "dnstt-in"
type = "dns-tunnel"
listen = "0.0.0.0"
listen_port = 53
protocol = "dnstt"          # dnstt | vaydns | noizdns | slipstream | masterdns | iodine
domain = "t.example.com"
private_key = "<hex-noise-private-key>"
record_type = "TXT"         # TXT | NULL | A | AAAA | CNAME | MX | SRV
clientid_size = 8           # VayDNS / NoizDNS
max_qname_len = 250         # VayDNS / NoizDNS
dnstt_compat = false
users = [
  { id = "alice", token = "<user-sub-token>" },
]
```

---

## Share URI Codecs (`zurvan-config`)

Zurvan parses and emits interoperable share URIs used by `zurvan run --uri`, `zurvan ping --uri`, and subscription feeds:

| Scheme | Format |
| :--- | :--- |
| `vless://` | `vless://{uuid}@{host}:{port}?security=reality&sni=...&fp=chrome&pbk=...&sid=...&flow=xtls-rprx-vision&encryption=...&type=tcp#{tag}` |
| `vmess://` | Base64 JSON (`v`, `ps`, `add`, `port`, `id`, `aid`, `scy`, `net`, `type`, `host`, `path`, `tls`, `sni`, `allowInsecure`) |
| `trojan://` | `trojan://{password}@{host}:{port}?security=tls&sni=...&type=ws&path=...#{tag}` |
| `ss://` | `ss://{sip022-or-base64-userinfo}@{host}:{port}#{tag}` |
| `hy2://` | `hy2://{password}@{host}:{port}?sni=...&obfs=salamander&obfs-password=...&mport=20000-20500#{tag}` |
| `tuic://` | `tuic://{uuid}:{password}@{host}:{port}?congestion_control=bbr&alpn=h3&sni=...#{tag}` |
| `anytls://` | `anytls://{password}@{host}:{port}?sni=...&fp=chrome#{tag}` |
| `wg://` | `wg://{private_key}@{host}:{port}?publickey=...&address=...&mtu=1280#{tag}` |
| `dnst://` | `dnst://{domain}/{protocol}/custom?token=...&pubkey=...&resolvers=1.1.1.1:53,8.8.8.8:53&record-type=TXT#{tag}` |
