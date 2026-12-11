# API Reference

Zurvan exposes four management and observability interfaces from `zurvan-api`:

1. **Control Plane & Clash-Compatible REST API** (`[api].rest_listen`)
2. **Prometheus Metrics** (`GET /metrics`)
3. **V2Ray-Compatible gRPC API** (`[api].grpc_listen` / `[experimental.v2ray_api]`)
4. **Shadowsocks Server Management (SSM) API** (`[[services]]` `type = "ssm-api"`)

---

## Authentication

When `[api].secret` is set, include it on every REST request using constant-time Bearer token validation:

```http
Authorization: Bearer <secret>
```

---

## Control Plane & Clash REST Endpoints

### Health, Version & Runtime Telemetry

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Returns `HealthInfo`: `status`, `version`, `uptime_secs`, `active_connections`, `dynamic_users`, `generation` |
| `GET` | `/version` | Returns version string and runtime metadata |
| `GET` | `/metrics` | Prometheus text exposition format (`0.0.4`) |
| `GET` | `/memory` | Current process RSS (`inuse`) and OS limit |
| `GET` | `/traffic` | Current uplink (`up`) and downlink (`down`) throughput |

### Connections & Session Control

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/connections` | Lists active proxy sessions (ID, metadata, upload/download bytes, start time, chain) |
| `DELETE` | `/connections/{id}` | Immediately cancels and terminates an active session by ID |

### Proxies, Selectors & Latency Probing

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/proxies` | Lists all outbounds and selector groups with current selection and type |
| `PUT` | `/proxies/{group}` | Switch active outbound in a `selector` group (`{"name": "edge-eu"}`) |
| `GET` | `/proxies/{name}/delay` | Measure real end-to-end HTTP 204 delay (`?url=...&timeout=5000`) |
| `GET` | `/proxies/{name}/tcping` | Measure TCP connect latency (`?timeout=5000`) |

### Dynamic Users, Billing Stats & Hot Reload

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/users` | List all dynamically added runtime users |
| `POST` | `/api/v1/users` | Hot-add a user without restarting (`{"id": "alice", "inbound_tag": "vless-in", "credential": "<uuid-or-token>"}`) |
| `DELETE` | `/api/v1/users/{id}` | Hot-revoke a user and disconnect future handshakes |
| `GET` | `/api/v1/stats/users` | Per-user traffic counters (`?reset=true` atomically resets counters after read) |
| `GET` | `/api/v1/stats/inbounds` | Per-inbound traffic counters (`?reset=true` atomically resets counters after read) |
| `POST` | `/api/v1/reload` | Validate and wait-free hot-reload a new TOML/JSON config body with 0 dropped sessions |

#### Example: Hot-Add User & Read Delta Stats

```bash
curl -s -X POST http://127.0.0.1:9090/api/v1/users \
  -H "Authorization: Bearer $SECRET" \
  -H "Content-Type: application/json" \
  -d '{"id":"alice","inbound_tag":"vless-reality","credential":"550e8400-e29b-41d4-a716-446655440000"}'

curl -s "http://127.0.0.1:9090/api/v1/stats/users?reset=true" \
  -H "Authorization: Bearer $SECRET"
```

---

## Prometheus Metrics (`GET /metrics`)

| Metric | Type | Description |
| :--- | :--- | :--- |
| `zurvan_active_connections` | `gauge` | Active proxy sessions |
| `zurvan_total_connections` | `counter` | Total accepted sessions since boot |
| `zurvan_bytes_up_total` | `counter` | Total uplink bytes relayed |
| `zurvan_bytes_down_total` | `counter` | Total downlink bytes relayed |
| `zurvan_dns_cache_hits_total` | `counter` | DNS cache hits |
| `zurvan_dns_cache_misses_total` | `counter` | DNS cache misses |
| `zurvan_offload_splice_total` | `counter` | Zero-copy Linux `splice(2)` relays |
| `zurvan_offload_ktls_total` | `counter` | Kernel TLS offloaded sessions |
| `zurvan_replayed_packets_dropped_total` | `counter` | Replay-filtered packets dropped |
| `zurvan_handshake_duration_ms` | `histogram` | Handshake latency buckets (`5`, `25`, `100`, `500`, `+Inf` ms) |
| `zurvan_process_rss_bytes` | `gauge` | Resident set size in bytes |
| `zurvan_process_open_fds` | `gauge` | Open file descriptors |

---

## V2Ray-Compatible gRPC API

Enable in `[experimental.v2ray_api]` (or `[api].grpc_listen`) for compatibility with legacy Xray/V2Ray tooling:

```toml
[experimental.v2ray_api]
listen = "127.0.0.1:10085"
services = ["StatsService", "HandlerService", "RoutingService", "LoggerService"]
```
