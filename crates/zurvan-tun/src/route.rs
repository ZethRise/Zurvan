//! Automatic system route & DNS setup with guaranteed RAII rollback on exit/drop.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tracing::{debug, warn};

/// System routing configuration for the TUN interface.
#[derive(Debug, Clone)]
pub struct TunRouteConfig {
    /// Target TUN interface name.
    pub interface: String,
    /// Install default routes (`0.0.0.0/0`, `::/0`) pointing into the TUN.
    pub auto_route: bool,
    /// Block non-TUN egress leaks when `auto_route` is enabled.
    pub strict_route: bool,
    /// Subnets excluded from TUN routing (e.g. LAN, upstream proxy server IPs).
    pub excluded_subnets: Vec<IpNet>,
    /// Interfaces excluded from TUN capture.
    pub excluded_interfaces: Vec<String>,
    /// Optional DNS servers to hijack into the TUN stack.
    pub dns_servers: Vec<IpAddr>,
    /// Policy routing table ID on Linux.
    pub route_table: u32,
    /// Firewall mark used to bypass TUN routing loops.
    pub bypass_fwmark: u32,
    /// Windows Wintun adapter `NET_LUID` (populated by `WindowsTunDevice::adapter_luid()`).
    pub interface_luid: Option<u64>,
    /// Windows physical egress NIC `if_index` for RFC1918 bypass routes.
    pub egress_if_index: Option<u32>,
    /// Physical default gateway IP (used on macOS for RFC1918 LAN/AirDrop bypass routes).
    pub egress_gateway: Option<IpAddr>,
    /// Active macOS Network Service name (e.g. `"Wi-Fi"`) for Split-DNS hijack & restore.
    pub macos_service: Option<String>,
    /// Assigned IPv4 address + prefix for the TUN adapter (used by Windows IP Helper / macOS `ifconfig`).
    pub inet4_address: Option<Ipv4Net>,
    /// Assigned IPv6 address + prefix for the TUN adapter (used by Windows IP Helper / macOS `ifconfig`).
    pub inet6_address: Option<Ipv6Net>,
    /// Interface MTU (used by Windows `SetIpInterfaceEntry` / macOS `ifconfig`).
    pub mtu: u16,
}

impl Default for TunRouteConfig {
    fn default() -> Self {
        Self {
            interface: "zurvan0".to_owned(),
            auto_route: true,
            strict_route: false,
            excluded_subnets: vec![
                "127.0.0.0/8".parse().unwrap_or_else(|_| unreachable!()),
                "::1/128".parse().unwrap_or_else(|_| unreachable!()),
            ],
            excluded_interfaces: Vec::new(),
            dns_servers: Vec::new(),
            route_table: 2026,
            bypass_fwmark: 0x0000_00FF,
            interface_luid: None,
            egress_if_index: None,
            egress_gateway: None,
            macos_service: None,
            inet4_address: "172.19.0.1/30".parse().ok(),
            inet6_address: "fdfe:dcba:9876::1/126".parse().ok(),
            mtu: 1500,
        }
    }
}

/// A single idempotent OS route/rule action paired with its rollback inverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAction {
    pub apply_cmd: String,
    pub rollback_cmd: String,
}

/// Build the platform-specific route installation & rollback plan for a [`TunRouteConfig`].
pub fn build_route_plan(cfg: &TunRouteConfig) -> Vec<RouteAction> {
    let mut actions = Vec::new();
    if !cfg.auto_route {
        return actions;
    }

    if cfg!(target_os = "linux") {
        actions.push(RouteAction {
            apply_cmd: format!(
                "ip rule add not fwmark {:#x} table {} pref 8500",
                cfg.bypass_fwmark, cfg.route_table
            ),
            rollback_cmd: format!(
                "ip rule del not fwmark {:#x} table {} pref 8500",
                cfg.bypass_fwmark, cfg.route_table
            ),
        });
        actions.push(RouteAction {
            apply_cmd: format!(
                "ip route replace default dev {} table {}",
                cfg.interface, cfg.route_table
            ),
            rollback_cmd: format!(
                "ip route del default dev {} table {}",
                cfg.interface, cfg.route_table
            ),
        });
        for subnet in &cfg.excluded_subnets {
            let ip_cmd = match subnet {
                IpNet::V4(_) => "ip",
                IpNet::V6(_) => "ip -6",
            };
            actions.push(RouteAction {
                apply_cmd: format!("{ip_cmd} rule add to {subnet} lookup main pref 8400"),
                rollback_cmd: format!("{ip_cmd} rule del to {subnet} lookup main pref 8400"),
            });
        }
        if cfg.strict_route {
            actions.push(RouteAction {
                apply_cmd: format!(
                    "ip -6 route replace default dev {} table {}",
                    cfg.interface, cfg.route_table
                ),
                rollback_cmd: format!(
                    "ip -6 route del default dev {} table {}",
                    cfg.interface, cfg.route_table
                ),
            });
        }
    } else {
        actions.push(RouteAction {
            apply_cmd: format!("route add default -interface {}", cfg.interface),
            rollback_cmd: format!("route delete default -interface {}", cfg.interface),
        });
    }

    actions
}

/// Apply `ip` commands using `ip -batch -` (IPv4) and `ip -6 -batch -` (IPv6).
/// When `force` is true, passes `-force` so `ip` continues past already-deleted entries.
fn run_ip_batch(cmds: &[&str], force: bool) -> zurvan_common::Result<()> {
    let mut v4_script = String::new();
    let mut v6_script = String::new();
    for cmd in cmds {
        if let Some(rest) = cmd.strip_prefix("ip -6 ") {
            v6_script.push_str(rest);
            v6_script.push('\n');
        } else if let Some(rest) = cmd.strip_prefix("ip ") {
            v4_script.push_str(rest);
            v4_script.push('\n');
        }
    }
    if !v4_script.is_empty() {
        let args: &[&str] = if force {
            &["-force", "-batch", "-"]
        } else {
            &["-batch", "-"]
        };
        exec_ip_batch(args, &v4_script, force)?;
    }
    if !v6_script.is_empty() {
        let args: &[&str] = if force {
            &["-6", "-force", "-batch", "-"]
        } else {
            &["-6", "-batch", "-"]
        };
        exec_ip_batch(args, &v6_script, force)?;
    }
    Ok(())
}
fn exec_ip_batch(args: &[&str], script: &str, ignore_err: bool) -> zurvan_common::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("ip")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(zurvan_common::ZurvanError::Io)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(zurvan_common::ZurvanError::Io)?;
    }
    let output = child
        .wait_with_output()
        .map_err(zurvan_common::ZurvanError::Io)?;
    if !ignore_err && !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(zurvan_common::ZurvanError::Other(format!(
            "ip {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(())
}
/// Callback invoked for each rollback command when [`RouteGuard`] drops.
pub type RollbackExecutor = Arc<dyn Fn(&str) + Send + Sync>;

/// RAII guard guaranteeing that installed system routes are rolled back in reverse order on drop.
pub struct RouteGuard {
    applied: Mutex<Vec<RouteAction>>,
    executor: RollbackExecutor,
    use_ip_batch: bool,
    #[cfg(windows)]
    windows_rollback: Mutex<Option<windows_route::WindowsRouteState>>,
    #[cfg(target_os = "macos")]
    macos_rollback: Mutex<Option<macos_route::MacOsRouteState>>,
}

impl std::fmt::Debug for RouteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.applied.lock().map_or(0, |v| v.len());
        f.debug_struct("RouteGuard")
            .field("applied_actions", &count)
            .finish_non_exhaustive()
    }
}

impl RouteGuard {
    /// Install a planned set of actions using the provided apply/rollback executors.
    ///
    /// If any `apply` step returns an error, all previously applied steps are rolled back
    /// immediately before returning.
    pub fn apply_with<F>(
        plan: Vec<RouteAction>,
        mut apply_exec: F,
        rollback_exec: RollbackExecutor,
    ) -> zurvan_common::Result<Self>
    where
        F: FnMut(&str) -> zurvan_common::Result<()>,
    {
        let mut applied: Vec<RouteAction> = Vec::with_capacity(plan.len());
        for action in plan {
            debug!(cmd = %action.apply_cmd, "applying TUN route action");
            if let Err(err) = apply_exec(&action.apply_cmd) {
                warn!(cmd = %action.apply_cmd, error = %err, "route apply failed; rolling back");
                for done in applied.into_iter().rev() {
                    (rollback_exec)(&done.rollback_cmd);
                }
                return Err(err);
            }
            applied.push(action);
        }
        Ok(Self {
            applied: Mutex::new(applied),
            executor: rollback_exec,
            use_ip_batch: false,
            #[cfg(windows)]
            windows_rollback: Mutex::new(None),
            #[cfg(target_os = "macos")]
            macos_rollback: Mutex::new(None),
        })
    }

    /// Apply a [`TunRouteConfig`] directly to the live OS routing table with RAII rollback.
    ///
    /// - On Linux: batches all `ip` commands into a single `ip -batch -` invocation.
    /// - On macOS: configures `utunN` via `ifconfig`, installs split-default & LAN bypass
    ///   routes via `/sbin/route`, configures Split-DNS via `networksetup`, and restores all
    ///   state verbatim on drop.
    /// - On Windows: uses IP Helper API (`CreateUnicastIpAddressEntry`, `SetIpInterfaceEntry`,
    ///   `SetInterfaceDnsSettings`, `CreateIpForwardEntry2`) with full RAII rollback.
    pub fn apply_system(cfg: &TunRouteConfig) -> zurvan_common::Result<Self> {
        #[cfg(windows)]
        {
            let state = windows_route::apply_windows_routes(cfg)?;
            Ok(Self {
                applied: Mutex::new(Vec::new()),
                executor: Arc::new(|_| {}),
                use_ip_batch: false,
                windows_rollback: Mutex::new(Some(state)),
            })
        }

        #[cfg(target_os = "macos")]
        {
            let state = macos_route::apply_macos_routes(cfg)?;
            Ok(Self {
                applied: Mutex::new(Vec::new()),
                executor: Arc::new(|_| {}),
                use_ip_batch: false,
                macos_rollback: Mutex::new(Some(state)),
            })
        }

        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let plan = build_route_plan(cfg);
            let rollback_exec: RollbackExecutor = Arc::new(|cmd: &str| {
                let _ = run_route_cmd(cmd);
            });

            if cfg!(target_os = "linux") && plan.iter().all(|a| a.apply_cmd.starts_with("ip ")) {
                // Clear any stale rules from a prior hard-killed run before applying.
                let rb_refs: Vec<&str> =
                    plan.iter().rev().map(|a| a.rollback_cmd.as_str()).collect();
                let _ = run_ip_batch(&rb_refs, true);

                let apply_refs: Vec<&str> = plan.iter().map(|a| a.apply_cmd.as_str()).collect();
                if let Err(err) = run_ip_batch(&apply_refs, false) {
                    let _ = run_ip_batch(&rb_refs, true);
                    return Err(err);
                }
                return Ok(Self {
                    applied: Mutex::new(plan),
                    executor: rollback_exec,
                    use_ip_batch: true,
                });
            }

            Self::apply_with(plan, run_route_cmd, rollback_exec)
        }
    }

    /// Manually roll back all routes immediately (idempotent).
    pub fn rollback_now(&self) {
        #[cfg(windows)]
        if let Ok(mut slot) = self.windows_rollback.lock()
            && let Some(state) = slot.take()
        {
            windows_route::rollback_windows_routes(state);
        }

        #[cfg(target_os = "macos")]
        if let Ok(mut slot) = self.macos_rollback.lock()
            && let Some(state) = slot.take()
        {
            macos_route::rollback_macos_routes(state);
        }

        if let Ok(mut applied) = self.applied.lock() {
            let actions: Vec<RouteAction> = applied.drain(..).rev().collect();
            if actions.is_empty() {
                return;
            }
            if self.use_ip_batch && actions.iter().all(|a| a.rollback_cmd.starts_with("ip ")) {
                let refs: Vec<&str> = actions.iter().map(|a| a.rollback_cmd.as_str()).collect();
                let _ = run_ip_batch(&refs, true);
                return;
            }
            for action in actions {
                debug!(cmd = %action.rollback_cmd, "rolling back TUN route action");
                (self.executor)(&action.rollback_cmd);
            }
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.rollback_now();
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn run_route_cmd(cmd: &str) -> zurvan_common::Result<()> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let Some((prog, args)) = parts.split_first() else {
        return Ok(());
    };
    let output = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(zurvan_common::ZurvanError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(zurvan_common::ZurvanError::Other(format!(
            "route command `{cmd}` failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(windows)]
mod windows_route {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ipnet::{IpNet, Ipv4Net, Ipv6Net};
    use tracing::{debug, warn};
    use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
        CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, GetBestRoute2,
        GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings,
        SetIpInterfaceEntry,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKADDR_INET,
    };
    use windows_sys::core::GUID;
    use zurvan_common::{Result, ZurvanError};

    use super::TunRouteConfig;

    pub(super) struct WindowsRouteState {
        interface_name: String,
        interface_guid: Option<GUID>,
        installed_routes: Vec<MIB_IPFORWARD_ROW2>,
    }

    // SAFETY: `MIB_IPFORWARD_ROW2` and `GUID` are plain C POD structs with no thread affinity.
    #[allow(unsafe_code)]
    unsafe impl Send for WindowsRouteState {}

    fn sockaddr_inet_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
        SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        }
    }

    fn sockaddr_inet_v6(ip: Ipv6Addr) -> SOCKADDR_INET {
        SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            },
        }
    }

    fn assign_unicast_v4(luid: NET_LUID_LH, net: Ipv4Net) -> Result<()> {
        // SAFETY: `InitializeUnicastIpAddressEntry` initializes all fields of `row`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&raw mut row);
            row.InterfaceLuid = luid;
            row.Address = sockaddr_inet_v4(net.addr());
            row.OnLinkPrefixLength = net.prefix_len();
            row.DadState = 4; // IpDadStatePreferred
            CreateUnicastIpAddressEntry(&raw const row)
        };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(ZurvanError::Other(format!(
                "CreateUnicastIpAddressEntry({net}) failed with Win32 error {rc}"
            )));
        }
        Ok(())
    }

    fn assign_unicast_v6(luid: NET_LUID_LH, net: Ipv6Net) -> Result<()> {
        // SAFETY: `InitializeUnicastIpAddressEntry` initializes all fields of `row`.
        #[allow(unsafe_code)]
        let rc = unsafe {
            let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&raw mut row);
            row.InterfaceLuid = luid;
            row.Address = sockaddr_inet_v6(net.addr());
            row.OnLinkPrefixLength = net.prefix_len();
            row.DadState = 4; // IpDadStatePreferred
            CreateUnicastIpAddressEntry(&raw const row)
        };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(ZurvanError::Other(format!(
                "CreateUnicastIpAddressEntry({net}) failed with Win32 error {rc}"
            )));
        }
        Ok(())
    }

    fn configure_interface_mtu_and_metric(luid: NET_LUID_LH, family: u16, mtu: u16) {
        // SAFETY: `MIB_IPINTERFACE_ROW` is zero-initialized, queried via `GetIpInterfaceEntry`,
        // updated, and applied via `SetIpInterfaceEntry`.
        #[allow(unsafe_code)]
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            row.Family = family;
            row.InterfaceLuid = luid;
            if GetIpInterfaceEntry(&raw mut row) == NO_ERROR {
                row.SitePrefixLength = 0;
                row.NlMtu = u32::from(mtu);
                row.UseAutomaticMetric = false;
                row.Metric = 1;
                let rc = SetIpInterfaceEntry(&raw mut row);
                if rc != NO_ERROR {
                    warn!(family, mtu, win32_err = rc, "SetIpInterfaceEntry failed");
                }
            }
        }
    }

    fn set_adapter_dns(guid: Option<GUID>, interface_name: &str, dns_servers: &[IpAddr]) {
        // Windows `SetInterfaceDnsSettings` requires separate IPv4 (`DNS_SETTING_NAMESERVER`)
        // and IPv6 (`DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER`) calls; mixing address families
        // in one call fails with ERROR_INVALID_PARAMETER (87).
        let v4_dns: Vec<String> = dns_servers
            .iter()
            .filter(|ip| ip.is_ipv4())
            .map(ToString::to_string)
            .collect();
        let v6_dns: Vec<String> = dns_servers
            .iter()
            .filter(|ip| ip.is_ipv6())
            .map(ToString::to_string)
            .collect();

        if let Some(g) = guid {
            let mut v4_ok = v4_dns.is_empty();
            if !v4_dns.is_empty() {
                let joined = v4_dns.join(",");
                let mut wide: Vec<u16> = joined.encode_utf16().chain(std::iter::once(0)).collect();
                let settings = DNS_INTERFACE_SETTINGS {
                    Version: DNS_INTERFACE_SETTINGS_VERSION1,
                    Flags: u64::from(DNS_SETTING_NAMESERVER),
                    NameServer: wide.as_mut_ptr(),
                    ..DNS_INTERFACE_SETTINGS::default()
                };
                // SAFETY: `wide` stays alive for the synchronous `SetInterfaceDnsSettings` call.
                #[allow(unsafe_code)]
                let rc = unsafe { SetInterfaceDnsSettings(g, &raw const settings) };
                if rc == NO_ERROR {
                    debug!(dns = %joined, "applied Windows IPv4 TUN DNS via SetInterfaceDnsSettings");
                    v4_ok = true;
                } else {
                    warn!(
                        win32_err = rc,
                        "SetInterfaceDnsSettings (IPv4) failed; falling back to netsh"
                    );
                }
            }
            if !v6_dns.is_empty() {
                let joined = v6_dns.join(",");
                let mut wide: Vec<u16> = joined.encode_utf16().chain(std::iter::once(0)).collect();
                let settings = DNS_INTERFACE_SETTINGS {
                    Version: DNS_INTERFACE_SETTINGS_VERSION1,
                    Flags: u64::from(DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER),
                    NameServer: wide.as_mut_ptr(),
                    ..DNS_INTERFACE_SETTINGS::default()
                };
                // SAFETY: `wide` stays alive for the synchronous `SetInterfaceDnsSettings` call.
                #[allow(unsafe_code)]
                let rc = unsafe { SetInterfaceDnsSettings(g, &raw const settings) };
                if rc == NO_ERROR {
                    debug!(dns = %joined, "applied Windows IPv6 TUN DNS via SetInterfaceDnsSettings");
                } else {
                    warn!(win32_err = rc, "SetInterfaceDnsSettings (IPv6) failed");
                }
            }
            if v4_ok {
                return;
            }
        }

        // Fallback to `netsh` for older Windows builds.
        if let Some(v4) = v4_dns.first() {
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &format!("name={interface_name}"),
                    "source=static",
                    &format!("address={v4}"),
                    "register=none",
                    "validate=no",
                ])
                .output();
        }
    }

    fn install_route_row(
        row: &MIB_IPFORWARD_ROW2,
        installed: &mut Vec<MIB_IPFORWARD_ROW2>,
    ) -> Result<()> {
        // SAFETY: `row` is a properly initialized `MIB_IPFORWARD_ROW2`.
        #[allow(unsafe_code)]
        let rc = unsafe { CreateIpForwardEntry2(row) };
        if rc == NO_ERROR {
            installed.push(*row);
            Ok(())
        } else if rc == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(ZurvanError::Other(format!(
                "CreateIpForwardEntry2 failed with Win32 error {rc}"
            )))
        }
    }

    fn make_tun_route_v4(
        luid: NET_LUID_LH,
        prefix: Ipv4Addr,
        prefix_len: u8,
    ) -> MIB_IPFORWARD_ROW2 {
        // SAFETY: `InitializeIpForwardEntry` initializes all required defaults.
        #[allow(unsafe_code)]
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&raw mut row);
            row.InterfaceLuid = luid;
            row.DestinationPrefix.Prefix = sockaddr_inet_v4(prefix);
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop = sockaddr_inet_v4(Ipv4Addr::UNSPECIFIED);
            row.Metric = 1;
            row
        }
    }

    fn make_tun_route_v6(
        luid: NET_LUID_LH,
        prefix: Ipv6Addr,
        prefix_len: u8,
    ) -> MIB_IPFORWARD_ROW2 {
        // SAFETY: `InitializeIpForwardEntry` initializes all required defaults.
        #[allow(unsafe_code)]
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&raw mut row);
            row.InterfaceLuid = luid;
            row.DestinationPrefix.Prefix = sockaddr_inet_v6(prefix);
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop = sockaddr_inet_v6(Ipv6Addr::UNSPECIFIED);
            row.Metric = 1;
            row
        }
    }

    fn detect_egress_gateway_v4(egress_luid: NET_LUID_LH) -> Option<SOCKADDR_INET> {
        let dest = sockaddr_inet_v4(Ipv4Addr::new(1, 1, 1, 1));
        // SAFETY: All pointers are valid stack-allocated structs.
        #[allow(unsafe_code)]
        unsafe {
            let mut best_route: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            let mut best_src: SOCKADDR_INET = std::mem::zeroed();
            let rc = GetBestRoute2(
                &raw const egress_luid,
                0,
                std::ptr::null(),
                &raw const dest,
                0,
                &raw mut best_route,
                &raw mut best_src,
            );
            (rc == NO_ERROR).then_some(best_route.NextHop)
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn apply_windows_routes(cfg: &TunRouteConfig) -> Result<WindowsRouteState> {
        let luid_raw = cfg.interface_luid.ok_or_else(|| {
            ZurvanError::Other("Windows TUN route setup requires interface_luid".to_owned())
        })?;
        let tun_luid = NET_LUID_LH { Value: luid_raw };

        // 1. Assign IPv4 / IPv6 addresses and configure MTU + low interface metric.
        if let Some(v4) = cfg.inet4_address {
            assign_unicast_v4(tun_luid, v4)?;
            configure_interface_mtu_and_metric(tun_luid, AF_INET, cfg.mtu);
        }
        if let Some(v6) = cfg.inet6_address {
            if let Err(err) = assign_unicast_v6(tun_luid, v6) {
                warn!(error = %err, "IPv6 TUN address assignment failed (continuing with IPv4)");
            } else {
                configure_interface_mtu_and_metric(tun_luid, AF_INET6, cfg.mtu);
            }
        }

        // Resolve adapter GUID for `SetInterfaceDnsSettings`.
        let mut guid = GUID::from_u128(0);
        // SAFETY: `tun_luid` and `guid` are valid stack values.
        #[allow(unsafe_code)]
        let interface_guid = unsafe {
            (ConvertInterfaceLuidToGuid(&raw const tun_luid, &raw mut guid) == NO_ERROR)
                .then_some(guid)
        };

        // 2. Configure DNS servers on the Wintun adapter (defaults to 172.19.0.2 / fdfe:dcba:9876::2).
        let dns_servers: Vec<IpAddr> = if cfg.dns_servers.is_empty() {
            let mut defaults = Vec::new();
            if cfg.inet4_address.is_some() {
                defaults.push(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)));
            }
            if cfg.inet6_address.is_some() {
                defaults.push(IpAddr::V6(Ipv6Addr::new(
                    0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2,
                )));
            }
            defaults
        } else {
            cfg.dns_servers.clone()
        };
        if !dns_servers.is_empty() {
            set_adapter_dns(interface_guid, &cfg.interface, &dns_servers);
        }

        let mut installed_routes = Vec::new();
        if !cfg.auto_route {
            return Ok(WindowsRouteState {
                interface_name: cfg.interface.clone(),
                interface_guid,
                installed_routes,
            });
        }

        // 3. Install split-default routes (0.0.0.0/1 + 128.0.0.0/1, and ::/1 + 8000::/1)
        //    pointing into the Wintun adapter so we override the default route cleanly.
        let mut try_install = |row: MIB_IPFORWARD_ROW2| -> Result<()> {
            if let Err(err) = install_route_row(&row, &mut installed_routes) {
                rollback_windows_routes(WindowsRouteState {
                    interface_name: cfg.interface.clone(),
                    interface_guid,
                    installed_routes: std::mem::take(&mut installed_routes),
                });
                return Err(err);
            }
            Ok(())
        };

        if cfg.inet4_address.is_some() {
            try_install(make_tun_route_v4(tun_luid, Ipv4Addr::UNSPECIFIED, 1))?;
            try_install(make_tun_route_v4(tun_luid, Ipv4Addr::new(128, 0, 0, 0), 1))?;
        }
        if cfg.inet6_address.is_some() {
            let _ = install_route_row(
                &make_tun_route_v6(tun_luid, Ipv6Addr::UNSPECIFIED, 1),
                &mut installed_routes,
            );
            let _ = install_route_row(
                &make_tun_route_v6(tun_luid, Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
                &mut installed_routes,
            );
        }

        // 4. Install explicit LAN/excluded bypass routes on the physical egress NIC.
        if let Some(egress_idx) = cfg.egress_if_index {
            let mut egress_luid = NET_LUID_LH { Value: 0 };
            // SAFETY: Valid stack out-pointer.
            #[allow(unsafe_code)]
            let ok = unsafe {
                ConvertInterfaceIndexToLuid(egress_idx, &raw mut egress_luid) == NO_ERROR
            };
            if ok && let Some(next_hop) = detect_egress_gateway_v4(egress_luid) {
                for subnet in &cfg.excluded_subnets {
                    if let IpNet::V4(v4net) = subnet {
                        // Skip loopback (already handled by Windows loopback interface).
                        if v4net.addr().is_loopback() {
                            continue;
                        }
                        // SAFETY: Initialize and populate bypass route row.
                        #[allow(unsafe_code)]
                        let row = unsafe {
                            let mut r: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
                            InitializeIpForwardEntry(&raw mut r);
                            r.InterfaceLuid = egress_luid;
                            r.DestinationPrefix.Prefix = sockaddr_inet_v4(v4net.network());
                            r.DestinationPrefix.PrefixLength = v4net.prefix_len();
                            r.NextHop = next_hop;
                            r.Metric = 1;
                            r
                        };
                        let _ = install_route_row(&row, &mut installed_routes);
                    }
                }
            }
        }

        Ok(WindowsRouteState {
            interface_name: cfg.interface.clone(),
            interface_guid,
            installed_routes,
        })
    }

    pub(super) fn rollback_windows_routes(state: WindowsRouteState) {
        // Delete every installed route in reverse order.
        for row in state.installed_routes.into_iter().rev() {
            // SAFETY: `row` was previously installed via `CreateIpForwardEntry2`.
            #[allow(unsafe_code)]
            unsafe {
                let _ = DeleteIpForwardEntry2(&raw const row);
            }
        }
        // Clear IPv4 & IPv6 DNS settings on the Wintun adapter.
        if let Some(g) = state.interface_guid {
            for flags in [
                u64::from(DNS_SETTING_NAMESERVER),
                u64::from(DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER),
            ] {
                let settings = DNS_INTERFACE_SETTINGS {
                    Version: DNS_INTERFACE_SETTINGS_VERSION1,
                    Flags: flags,
                    NameServer: std::ptr::null_mut(),
                    ..DNS_INTERFACE_SETTINGS::default()
                };
                // SAFETY: Clearing NameServer with NULL resets DNS on the interface.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = SetInterfaceDnsSettings(g, &raw const settings);
                }
            }
        } else {
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &format!("name={}", state.interface_name),
                    "source=dhcp",
                ])
                .output();
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_route {
    use std::net::{IpAddr, Ipv4Addr};
    use std::process::Command;

    use ipnet::IpNet;
    use tracing::{debug, warn};
    use zurvan_common::{Result, ZurvanError};

    use super::TunRouteConfig;

    pub(super) struct MacOsRouteState {
        rollback_routes: Vec<Vec<String>>,
        dns_restore: Option<(String, Vec<String>)>,
    }

    fn run_cmd(prog: &str, args: &[String]) -> Result<()> {
        debug!(program = prog, ?args, "executing macOS TUN network command");
        let output = Command::new(prog)
            .args(args)
            .output()
            .map_err(ZurvanError::Io)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ZurvanError::Other(format!(
                "`{prog} {}` failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn flush_macos_dns_cache() {
        let _ = Command::new("dscacheutil").arg("-flushcache").output();
        let _ = Command::new("killall")
            .args(["-HUP", "mDNSResponder"])
            .output();
    }

    fn snapshot_macos_dns(service: &str) -> Vec<String> {
        let Ok(output) = Command::new("networksetup")
            .args(["-getdnsservers", service])
            .output()
        else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.contains("There aren't any DNS Servers"))
            .map(str::to_owned)
            .collect()
    }

    fn set_macos_dns(service: &str, servers: &[String]) {
        let mut args = vec!["-setdnsservers".to_owned(), service.to_owned()];
        if servers.is_empty() {
            args.push("Empty".to_owned());
        } else {
            args.extend(servers.iter().cloned());
        }
        if let Err(err) = run_cmd("networksetup", &args) {
            warn!(service, error = %err, "failed to update macOS DNS servers");
        }
    }

    fn ipv4_peer_for(addr: Ipv4Addr) -> Ipv4Addr {
        let oct = addr.octets();
        let peer_last = if oct[3] < 254 { oct[3] + 1 } else { oct[3] - 1 };
        Ipv4Addr::new(oct[0], oct[1], oct[2], peer_last)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn apply_macos_routes(cfg: &TunRouteConfig) -> Result<MacOsRouteState> {
        let iface = cfg.interface.as_str();
        let mtu = cfg.mtu.to_string();

        // 1. Configure utun IPv4 & IPv6 addresses and bring interface up.
        if let Some(v4) = cfg.inet4_address {
            let local = v4.addr().to_string();
            let peer = ipv4_peer_for(v4.addr()).to_string();
            let netmask = v4.netmask().to_string();
            run_cmd(
                "/sbin/ifconfig",
                &[
                    iface.to_owned(),
                    "inet".to_owned(),
                    local,
                    peer,
                    "netmask".to_owned(),
                    netmask,
                    "mtu".to_owned(),
                    mtu,
                    "up".to_owned(),
                ],
            )?;
        }
        if let Some(v6) = cfg.inet6_address {
            let v6_cidr = format!("{}/{}", v6.addr(), v6.prefix_len());
            if let Err(err) = run_cmd(
                "/sbin/ifconfig",
                &[
                    iface.to_owned(),
                    "inet6".to_owned(),
                    v6_cidr,
                    "up".to_owned(),
                ],
            ) {
                warn!(error = %err, "macOS IPv6 utun address assignment failed (continuing with IPv4)");
            }
        }

        let mut rollback_routes: Vec<Vec<String>> = Vec::new();
        let mut dns_restore: Option<(String, Vec<String>)> = None;

        if !cfg.auto_route {
            return Ok(MacOsRouteState {
                rollback_routes,
                dns_restore,
            });
        }

        // 2. Install split-default routes pointing into utunN.
        let mut add_route = |add_args: Vec<String>, del_args: Vec<String>| -> Result<()> {
            // Clear stale route if a prior run crashed.
            let _ = run_cmd("/sbin/route", &del_args);
            if let Err(err) = run_cmd("/sbin/route", &add_args) {
                rollback_macos_routes(MacOsRouteState {
                    rollback_routes: std::mem::take(&mut rollback_routes),
                    dns_restore: None,
                });
                return Err(err);
            }
            rollback_routes.push(del_args);
            Ok(())
        };

        if cfg.inet4_address.is_some() {
            for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
                add_route(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-net".into(),
                        cidr.into(),
                        "-interface".into(),
                        iface.into(),
                    ],
                    vec![
                        "-n".into(),
                        "delete".into(),
                        "-net".into(),
                        cidr.into(),
                        "-interface".into(),
                        iface.into(),
                    ],
                )?;
            }
        }
        if cfg.inet6_address.is_some() {
            for cidr in ["::/1", "8000::/1"] {
                let del_args = vec![
                    "-n".into(),
                    "delete".into(),
                    "-inet6".into(),
                    cidr.into(),
                    "-interface".into(),
                    iface.into(),
                ];
                let add_args = vec![
                    "-n".into(),
                    "add".into(),
                    "-inet6".into(),
                    cidr.into(),
                    "-interface".into(),
                    iface.into(),
                ];
                let _ = run_cmd("/sbin/route", &del_args);
                if run_cmd("/sbin/route", &add_args).is_ok() {
                    rollback_routes.push(del_args);
                }
            }
        }

        // 3. Install RFC1918 LAN / AirDrop bypass routes via physical default gateway.
        if let Some(IpAddr::V4(gw)) = cfg.egress_gateway {
            let gw_str = gw.to_string();
            for subnet in &cfg.excluded_subnets {
                if let IpNet::V4(v4net) = subnet {
                    if v4net.addr().is_loopback() {
                        continue;
                    }
                    let cidr = format!("{}/{}", v4net.network(), v4net.prefix_len());
                    let del_args = vec!["-n".into(), "delete".into(), "-net".into(), cidr.clone()];
                    let add_args = vec![
                        "-n".into(),
                        "add".into(),
                        "-net".into(),
                        cidr,
                        gw_str.clone(),
                    ];
                    let _ = run_cmd("/sbin/route", &del_args);
                    if run_cmd("/sbin/route", &add_args).is_ok() {
                        rollback_routes.push(del_args);
                    }
                }
            }
        }

        // 4. Snapshot and hijack macOS Network Service DNS for Split-DNS / FakeIP.
        if let Some(service) = &cfg.macos_service {
            let prev_dns = snapshot_macos_dns(service);
            let target_dns: Vec<String> = if cfg.dns_servers.is_empty() {
                cfg.inet4_address
                    .map(|v4| vec![ipv4_peer_for(v4.addr()).to_string()])
                    .unwrap_or_default()
            } else {
                cfg.dns_servers.iter().map(ToString::to_string).collect()
            };
            if !target_dns.is_empty() {
                set_macos_dns(service, &target_dns);
                flush_macos_dns_cache();
                dns_restore = Some((service.clone(), prev_dns));
            }
        }

        Ok(MacOsRouteState {
            rollback_routes,
            dns_restore,
        })
    }

    pub(super) fn rollback_macos_routes(state: MacOsRouteState) {
        for del_args in state.rollback_routes.into_iter().rev() {
            let _ = run_cmd("/sbin/route", &del_args);
        }
        if let Some((service, prev_dns)) = state.dns_restore {
            set_macos_dns(&service, &prev_dns);
            flush_macos_dns_cache();
        }
    }
}
