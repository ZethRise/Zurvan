# TUN, TPROXY & System Proxy

Zurvan provides native OS traffic capture on **Linux, Windows, macOS, and Android**, backed by a pure-Rust userspace L3→L4 stack (`zurvan-tun`) with TCP out-of-order reassembly/retransmission, UDP, ICMPv4/v6 echo, NAT64, and automatic RAII rollback on exit.

---

## Platform Capabilities

| Feature | Linux | Windows | macOS | Android |
| :--- | :--- | :--- | :--- | :--- |
| **Native TUN** | `/dev/net/tun` + `ip -batch` (`table 2026`) | **Wintun** (`wintun.dll`, 4 MiB ring) + IP Helper API | Darwin **`utun`** (`PF_SYSTEM` + `AsyncFd`) | Zero-root **`VpnService` FD handoff** (`zurvan_attach_tun_fd`) |
| **Loop Prevention** | `SO_MARK = 0xFF` | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` | `IP_BOUND_IF` / `IPV6_BOUND_IF` | `VpnService.protect(fd)` callback or `SCM_RIGHTS` `protect_path` |
| **System Proxy** | GNOME (`gsettings`) & KDE (`kwriteconfig5/6`) | Registry (`Internet Settings`) + WinINet refresh | Dynamic `networksetup` active service | System-wide `VpnService` |
| **Process Lookup** | `/proc/net/{tcp,udp}` + `/proc/<pid>/comm` | `GetExtendedTcpTable` / `QueryFullProcessImageNameW` | Native `libproc` (`proc_pidfdinfo` + `proc_pidpath`) | `ProcessLookupHook` (`ConnectivityManager`) + `/proc` UID |
| **Graceful Shutdown** | `SIGINT` / `SIGTERM` / `SIGHUP` | `Ctrl+C` + `SetConsoleCtrlHandler` | `SIGINT` / `SIGTERM` / `SIGHUP` | `onRevoke` / `onDestroy` → `zurvan_stop()` |

---

## Full-System TUN Mode

### Quick CLI Launch

```bash
# Linux / macOS
sudo zurvan run -c config.toml --tun --fakeip

# Windows (Administrator PowerShell, with wintun.dll next to zurvan.exe)
.\zurvan.exe run -c config.toml --tun --fakeip
```

### Declarative TUN Inbound (`config.toml`)

```toml
[[inbounds]]
tag = "tun-in"
type = "tun"
interface_name = "zurvan0"
inet4_address = "172.19.0.1/30"
mtu = 1500
auto_route = true
strict_route = true
sniff = true
```

All routing table changes, DNS settings, and interface state are restored automatically via RAII guards when Zurvan exits cleanly.

---

## Linux Transparent Proxy (`TPROXY` / `REDIRECT`)

For Linux routers and gateways, `TPROXY` captures both TCP and UDP without a TUN interface:

```bash
sudo zurvan run -c config.toml --tproxy --tproxy-port 12345
```

Configure `sockopt.mark = 255` (`0xFF`) on direct/proxy outbounds so outbound proxy traffic bypasses the `nftables` `TPROXY` mark rule without looping.

---

## OS System Proxy

Enable system-wide HTTP/SOCKS proxy settings without elevated privileges:

```bash
zurvan run --uri "vless://..." --system-proxy
```

Zurvan snapshots the current OS proxy state before applying changes and restores the exact prior settings on exit.

---

## Background Service Packaging

| Platform | Script / Unit |
| :--- | :--- |
| **Linux (`systemd`)** | `packaging/zurvan.service` |
| **Windows (SYSTEM Task)** | `packaging/install-windows-service.ps1` |
| **macOS (`launchd`)** | `packaging/com.zurvan.proxy.plist` + `packaging/install-macos-service.sh` |
| **Android (SDK / NDK)** | `packaging/android/build-android.sh`, `ZurvanCore.kt`, `ZurvanVpnService.kt`, `zurvan.h` |
