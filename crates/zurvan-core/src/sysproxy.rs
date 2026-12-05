//! Desktop OS System Proxy controller (GNOME, KDE Plasma, macOS, Windows) with guaranteed RAII restore.

use std::process::Command;
use std::sync::{Arc, Mutex};

use tracing::{debug, info, warn};
use zurvan_common::{Result, ZurvanError};

/// Configuration for the OS-level system proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyConfig {
    /// Local proxy host (typically `127.0.0.1`).
    pub host: String,
    /// Local HTTP/HTTPS proxy port (mixed inbound port).
    pub http_port: u16,
    /// Local SOCKS5 proxy port (same as `http_port` for mixed inbound).
    pub socks_port: u16,
    /// Hosts/CIDRs that bypass the system proxy.
    pub bypass: Vec<String>,
}

impl SystemProxyConfig {
    /// Create a default configuration pointing at a local mixed HTTP+SOCKS5 listener.
    pub fn local_mixed(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            http_port: port,
            socks_port: port,
            bypass: vec![
                "localhost".to_owned(),
                "127.0.0.0/8".to_owned(),
                "::1".to_owned(),
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
            ],
        }
    }
}

/// Detected desktop environment / OS system proxy backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemProxyBackend {
    /// GNOME / Cinnamon / MATE / Ubuntu (`gsettings`).
    Gnome,
    /// KDE Plasma 5/6 (`kwriteconfig6` or `kwriteconfig5`).
    Kde { plasma6: bool },
    /// macOS (`networksetup`).
    MacOs,
    /// Windows (`HKCU\...\Internet Settings` + WinINet `InternetSetOptionW`).
    Windows,
    /// No supported desktop proxy backend detected.
    Unsupported,
}

impl SystemProxyBackend {
    /// Detect the active desktop proxy backend on this host.
    pub fn detect() -> Self {
        if cfg!(target_os = "windows") {
            return Self::Windows;
        }
        if cfg!(target_os = "macos") {
            return Self::MacOs;
        }
        if !cfg!(target_os = "linux") {
            return Self::Unsupported;
        }

        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .or_else(|_| std::env::var("DESKTOP_SESSION"))
            .unwrap_or_default()
            .to_ascii_lowercase();

        if desktop.contains("kde") || desktop.contains("plasma") {
            if command_exists("kwriteconfig6") {
                return Self::Kde { plasma6: true };
            }
            if command_exists("kwriteconfig5") {
                return Self::Kde { plasma6: false };
            }
        }

        if command_exists("gsettings") {
            return Self::Gnome;
        }
        if command_exists("kwriteconfig6") {
            return Self::Kde { plasma6: true };
        }
        if command_exists("kwriteconfig5") {
            return Self::Kde { plasma6: false };
        }

        Self::Unsupported
    }
}

fn command_exists(program: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {program} >/dev/null 2>&1"))
        .status()
        .is_ok_and(|s| s.success())
}

/// A single shell-free command invocation (`program` + `args`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysProxyCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl SysProxyCommand {
    fn new(program: impl Into<String>, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

/// Build the `(enable_commands, disable_commands)` plan for a given backend and config.
#[allow(clippy::too_many_lines)]
pub fn build_system_proxy_plan(
    backend: SystemProxyBackend,
    cfg: &SystemProxyConfig,
) -> (Vec<SysProxyCommand>, Vec<SysProxyCommand>) {
    match backend {
        SystemProxyBackend::Gnome => {
            let bypass_list = format!(
                "[{}]",
                cfg.bypass
                    .iter()
                    .map(|b| format!("'{b}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let enable = vec![
                SysProxyCommand::new(
                    "gsettings",
                    ["set", "org.gnome.system.proxy", "mode", "manual"],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    ["set", "org.gnome.system.proxy.http", "host", &cfg.host],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    [
                        "set",
                        "org.gnome.system.proxy.http",
                        "port",
                        &cfg.http_port.to_string(),
                    ],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    ["set", "org.gnome.system.proxy.https", "host", &cfg.host],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    [
                        "set",
                        "org.gnome.system.proxy.https",
                        "port",
                        &cfg.http_port.to_string(),
                    ],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    ["set", "org.gnome.system.proxy.socks", "host", &cfg.host],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    [
                        "set",
                        "org.gnome.system.proxy.socks",
                        "port",
                        &cfg.socks_port.to_string(),
                    ],
                ),
                SysProxyCommand::new(
                    "gsettings",
                    [
                        "set",
                        "org.gnome.system.proxy",
                        "ignore-hosts",
                        &bypass_list,
                    ],
                ),
            ];
            let disable = vec![SysProxyCommand::new(
                "gsettings",
                ["set", "org.gnome.system.proxy", "mode", "none"],
            )];
            (enable, disable)
        }
        SystemProxyBackend::Kde { plasma6 } => {
            let bin = if plasma6 {
                "kwriteconfig6"
            } else {
                "kwriteconfig5"
            };
            let http_url = format!("http://{}:{}", cfg.host, cfg.http_port);
            let socks_url = format!("socks://{}:{}", cfg.host, cfg.socks_port);
            let bypass_csv = cfg.bypass.join(",");
            let enable = vec![
                SysProxyCommand::new(
                    bin,
                    [
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        "1",
                    ],
                ),
                SysProxyCommand::new(
                    bin,
                    [
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "httpProxy",
                        &http_url,
                    ],
                ),
                SysProxyCommand::new(
                    bin,
                    [
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "httpsProxy",
                        &http_url,
                    ],
                ),
                SysProxyCommand::new(
                    bin,
                    [
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "socksProxy",
                        &socks_url,
                    ],
                ),
                SysProxyCommand::new(
                    bin,
                    [
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "NoProxyFor",
                        &bypass_csv,
                    ],
                ),
            ];
            let disable = vec![SysProxyCommand::new(
                bin,
                [
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                    "0",
                ],
            )];
            (enable, disable)
        }
        SystemProxyBackend::MacOs => {
            let service = "Wi-Fi";
            let enable = build_macos_enable_commands(service, cfg);
            let disable = vec![
                SysProxyCommand::new("networksetup", ["-setwebproxystate", service, "off"]),
                SysProxyCommand::new("networksetup", ["-setsecurewebproxystate", service, "off"]),
                SysProxyCommand::new(
                    "networksetup",
                    ["-setsocksfirewallproxystate", service, "off"],
                ),
            ];
            (enable, disable)
        }
        SystemProxyBackend::Windows | SystemProxyBackend::Unsupported => (Vec::new(), Vec::new()),
    }
}

/// A single macOS `networksetup` proxy endpoint (HTTP, HTTPS, or SOCKS5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacOsProxyEndpoint {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

/// Snapshot of a macOS Network Service's proxy state captured before modification
/// so RAII restore returns the exact previous settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacOsProxySnapshot {
    pub service: String,
    pub http: MacOsProxyEndpoint,
    pub https: MacOsProxyEndpoint,
    pub socks: MacOsProxyEndpoint,
    pub bypass_domains: Vec<String>,
}

/// Parse `networksetup -listallhardwareports` to map a BSD interface (e.g. `en0`)
/// to its macOS Network Service / Hardware Port name (e.g. `"Wi-Fi"`).
pub fn parse_macos_hardware_ports(output: &str, bsd_device: &str) -> Option<String> {
    let mut current_port: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(rest.trim().to_owned());
        } else if let Some(rest) = trimmed.strip_prefix("Device:") {
            if rest.trim() == bsd_device {
                return current_port;
            }
            current_port = None;
        }
    }
    None
}

/// Parse `networksetup -listallnetworkservices` into enabled service names
/// (skipping the header line and `*`-prefixed disabled services).
pub fn parse_macos_network_services(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_owned)
        .collect()
}

/// Parse the output of `networksetup -getwebproxy` / `-getsecurewebproxy` / `-getsocksfirewallproxy`.
pub fn parse_macos_proxy_query(output: &str) -> MacOsProxyEndpoint {
    let mut ep = MacOsProxyEndpoint::default();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Enabled:") {
            ep.enabled = rest.trim().eq_ignore_ascii_case("yes");
        } else if let Some(rest) = trimmed.strip_prefix("Server:") {
            rest.trim().clone_into(&mut ep.server);
        } else if let Some(rest) = trimmed.strip_prefix("Port:") {
            ep.port = rest.trim().parse().unwrap_or(0);
        }
    }
    ep
}

/// Format bypass domains for `networksetup -setproxybypassdomains`, adding `*.local`
/// and deduplicating entries.
pub fn format_macos_bypass_domains(bypass: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |item: String| {
        if !out.iter().any(|e: &String| e.eq_ignore_ascii_case(&item)) {
            out.push(item);
        }
    };
    for raw in bypass {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique(trimmed.to_owned());
        }
    }
    push_unique("*.local".to_owned());
    out
}

/// Build the `networksetup` commands to enable HTTP, HTTPS, SOCKS5, and bypass domains
/// on a specific macOS Network Service.
pub fn build_macos_enable_commands(service: &str, cfg: &SystemProxyConfig) -> Vec<SysProxyCommand> {
    let http_port = cfg.http_port.to_string();
    let socks_port = cfg.socks_port.to_string();
    let mut cmds = vec![
        SysProxyCommand::new(
            "networksetup",
            ["-setwebproxy", service, &cfg.host, &http_port],
        ),
        SysProxyCommand::new(
            "networksetup",
            ["-setsecurewebproxy", service, &cfg.host, &http_port],
        ),
        SysProxyCommand::new(
            "networksetup",
            ["-setsocksfirewallproxy", service, &cfg.host, &socks_port],
        ),
    ];
    let bypass = format_macos_bypass_domains(&cfg.bypass);
    if !bypass.is_empty() {
        let mut args = vec!["-setproxybypassdomains".to_owned(), service.to_owned()];
        args.extend(bypass);
        cmds.push(SysProxyCommand::new("networksetup", args));
    }
    cmds
}

/// Build exact `networksetup` restore commands from a pre-change [`MacOsProxySnapshot`].
pub fn build_macos_restore_commands(snap: &MacOsProxySnapshot) -> Vec<SysProxyCommand> {
    let mut cmds = Vec::new();
    let svc = snap.service.as_str();

    for (ep, set_flag, state_flag) in [
        (&snap.http, "-setwebproxy", "-setwebproxystate"),
        (&snap.https, "-setsecurewebproxy", "-setsecurewebproxystate"),
        (
            &snap.socks,
            "-setsocksfirewallproxy",
            "-setsocksfirewallproxystate",
        ),
    ] {
        if ep.enabled && !ep.server.is_empty() && ep.port > 0 {
            let port = ep.port.to_string();
            cmds.push(SysProxyCommand::new(
                "networksetup",
                [set_flag, svc, &ep.server, &port],
            ));
            cmds.push(SysProxyCommand::new(
                "networksetup",
                [state_flag, svc, "on"],
            ));
        } else {
            cmds.push(SysProxyCommand::new(
                "networksetup",
                [state_flag, svc, "off"],
            ));
        }
    }

    let mut bypass_args = vec!["-setproxybypassdomains".to_owned(), svc.to_owned()];
    if snap.bypass_domains.is_empty() {
        bypass_args.push("Empty".to_owned());
    } else {
        bypass_args.extend(snap.bypass_domains.iter().cloned());
    }
    cmds.push(SysProxyCommand::new("networksetup", bypass_args));
    cmds
}

/// Detect the active primary macOS Network Service name (e.g. `"Wi-Fi"`, `"Ethernet"`,
/// `"USB 10/100/1000 LAN"`) by correlating the default egress BSD device (`en0`) with
/// `networksetup -listallhardwareports`.
pub fn detect_macos_active_service() -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        let hw_out = Command::new("networksetup")
            .arg("-listallhardwareports")
            .output()
            .map_err(ZurvanError::Io)?;
        let hw_text = String::from_utf8_lossy(&hw_out.stdout);

        if let Ok((_idx, bsd_iface)) = zurvan_net::detect_default_egress_interface()
            && let Some(service) = parse_macos_hardware_ports(&hw_text, &bsd_iface)
        {
            return Ok(service);
        }

        let svc_out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(ZurvanError::Io)?;
        let svc_text = String::from_utf8_lossy(&svc_out.stdout);
        if let Some(first) = parse_macos_network_services(&svc_text).into_iter().next() {
            return Ok(first);
        }
        Ok("Wi-Fi".to_owned())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(ZurvanError::Other(
            "detect_macos_active_service is only available on macOS".to_owned(),
        ))
    }
}

/// Read the current macOS system proxy configuration for `service`.
pub fn read_macos_system_proxy(service: &str) -> Result<MacOsProxySnapshot> {
    #[cfg(target_os = "macos")]
    {
        let query = |flag: &str| -> Result<String> {
            let out = Command::new("networksetup")
                .args([flag, service])
                .output()
                .map_err(ZurvanError::Io)?;
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        };

        let http = parse_macos_proxy_query(&query("-getwebproxy")?);
        let https = parse_macos_proxy_query(&query("-getsecurewebproxy")?);
        let socks = parse_macos_proxy_query(&query("-getsocksfirewallproxy")?);
        let bypass_raw = query("-getproxybypassdomains")?;
        let bypass_domains: Vec<String> = bypass_raw
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with("There aren't any Any bypass")
                    && !l.contains("There aren't any")
            })
            .map(str::to_owned)
            .collect();

        Ok(MacOsProxySnapshot {
            service: service.to_owned(),
            http,
            https,
            socks,
            bypass_domains,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = service;
        Err(ZurvanError::Other(
            "read_macos_system_proxy is only available on macOS".to_owned(),
        ))
    }
}

/// Snapshot of Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
/// proxy values captured before modifying the system proxy so RAII restore is exact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsProxySnapshot {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

/// Format the Windows `ProxyServer` registry value for `cfg`.
///
/// When HTTP and SOCKS share the same mixed port, returns `"host:port"`.
/// When they differ, returns `"http=host:http_port;https=host:http_port;socks=host:socks_port"`.
pub fn format_windows_proxy_server(cfg: &SystemProxyConfig) -> String {
    if cfg.http_port == cfg.socks_port {
        format!("{}:{}", cfg.host, cfg.http_port)
    } else {
        format!(
            "http={}:{};https={}:{};socks={}:{}",
            cfg.host, cfg.http_port, cfg.host, cfg.http_port, cfg.host, cfg.socks_port
        )
    }
}

/// Format a bypass list into Windows WinINet `ProxyOverride` semicolon-delimited syntax,
/// expanding common RFC1918 CIDRs into WinINet wildcard patterns and appending `<local>`.
pub fn format_windows_proxy_override(bypass: &[String]) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut push_unique = |item: String| {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(&item)) {
            entries.push(item);
        }
    };

    for raw in bypass {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "::1" {
            continue;
        }
        match trimmed {
            "127.0.0.0/8" => push_unique("127.*".to_owned()),
            "10.0.0.0/8" => push_unique("10.*".to_owned()),
            "172.16.0.0/12" => {
                for second in 16..=31 {
                    push_unique(format!("172.{second}.*"));
                }
            }
            "192.168.0.0/16" => push_unique("192.168.*".to_owned()),
            other => push_unique(other.to_owned()),
        }
    }
    push_unique("<local>".to_owned());
    entries.join(";")
}

/// Abstraction over Windows Registry + WinINet operations so snapshot/apply/restore
/// state transitions can be unit-tested on any OS.
trait WindowsProxyStore: Send + Sync {
    #[cfg(any(windows, test))]
    fn read_snapshot(&self) -> Result<WindowsProxySnapshot>;
    fn write_snapshot(&self, snap: &WindowsProxySnapshot) -> Result<()>;
    fn broadcast_refresh(&self) -> Result<()>;
}

/// Read the current Windows Internet Settings proxy configuration from the registry.
pub fn read_windows_system_proxy() -> Result<WindowsProxySnapshot> {
    #[cfg(windows)]
    {
        NativeWindowsProxyStore.read_snapshot()
    }
    #[cfg(not(windows))]
    {
        Err(ZurvanError::Other(
            "Windows system proxy registry is only available on Windows".to_owned(),
        ))
    }
}

#[cfg(windows)]
struct NativeWindowsProxyStore;

#[cfg(windows)]
impl NativeWindowsProxyStore {
    const SUBKEY: &'static str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key(
        sam: windows_sys::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> Result<windows_sys::Win32::System::Registry::HKEY> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, RegOpenKeyExW};

        let subkey_w = Self::to_wide_nul(Self::SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `hkey` is a valid out-pointer.
        #[allow(unsafe_code)]
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, sam, &raw mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(ZurvanError::Other(format!(
                "RegOpenKeyExW('{}') failed with Win32 error {rc}",
                Self::SUBKEY
            )));
        }
        Ok(hkey)
    }

    fn read_dword(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        name: &str,
    ) -> Result<Option<u32>> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{REG_DWORD, REG_VALUE_TYPE, RegQueryValueExW};

        let name_w = Self::to_wide_nul(name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut val: u32 = 0;
        let mut size: u32 = 4;
        // SAFETY: `val` is 4 bytes and `size` matches its capacity.
        #[allow(unsafe_code)]
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &raw mut val_type,
                (&raw mut val).cast::<u8>(),
                &raw mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(ZurvanError::Other(format!(
                "RegQueryValueExW('{name}') failed with Win32 error {rc}"
            )));
        }
        if val_type != REG_DWORD {
            return Ok(None);
        }
        Ok(Some(val))
    }

    fn read_sz(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        name: &str,
    ) -> Result<Option<String>> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegQueryValueExW,
        };

        let name_w = Self::to_wide_nul(name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: Querying required byte length with null data pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &raw mut val_type,
                std::ptr::null_mut(),
                &raw mut byte_len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(ZurvanError::Other(format!(
                "RegQueryValueExW('{name}') size query failed with Win32 error {rc}"
            )));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }
        if byte_len == 0 {
            return Ok(Some(String::new()));
        }

        let mut buf = vec![0_u8; byte_len as usize];
        // SAFETY: `buf` has `byte_len` writable bytes.
        #[allow(unsafe_code)]
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &raw mut val_type,
                buf.as_mut_ptr(),
                &raw mut byte_len,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(ZurvanError::Other(format!(
                "RegQueryValueExW('{name}') read failed with Win32 error {rc}"
            )));
        }

        let wide: Vec<u16> = buf[..byte_len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .collect();
        let trimmed_len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        Ok(Some(String::from_utf16_lossy(&wide[..trimmed_len])))
    }

    fn set_or_delete_dword(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        name: &str,
        value: Option<u32>,
    ) -> Result<()> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{REG_DWORD, RegDeleteValueW, RegSetValueExW};

        let name_w = Self::to_wide_nul(name);
        match value {
            Some(v) => {
                let bytes = v.to_ne_bytes();
                // SAFETY: `bytes` is a 4-byte aligned buffer for `REG_DWORD`.
                #[allow(unsafe_code)]
                let rc = unsafe {
                    RegSetValueExW(hkey, name_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4)
                };
                if rc != ERROR_SUCCESS {
                    return Err(ZurvanError::Other(format!(
                        "RegSetValueExW('{name}') failed with Win32 error {rc}"
                    )));
                }
            }
            None => {
                // SAFETY: `name_w` is a valid NUL-terminated UTF-16 string.
                #[allow(unsafe_code)]
                let rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(ZurvanError::Other(format!(
                        "RegDeleteValueW('{name}') failed with Win32 error {rc}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn set_or_delete_sz(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        name: &str,
        value: Option<&str>,
    ) -> Result<()> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{REG_SZ, RegDeleteValueW, RegSetValueExW};

        let name_w = Self::to_wide_nul(name);
        match value {
            Some(s) => {
                let wide = Self::to_wide_nul(s);
                let byte_len = u32::try_from(wide.len() * 2).map_err(|_| {
                    ZurvanError::Other(format!("registry value '{name}' exceeds u32 length"))
                })?;
                // SAFETY: `wide` is NUL-terminated UTF-16 readable for `byte_len` bytes.
                #[allow(unsafe_code)]
                let rc = unsafe {
                    RegSetValueExW(
                        hkey,
                        name_w.as_ptr(),
                        0,
                        REG_SZ,
                        wide.as_ptr().cast::<u8>(),
                        byte_len,
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(ZurvanError::Other(format!(
                        "RegSetValueExW('{name}') failed with Win32 error {rc}"
                    )));
                }
            }
            None => {
                // SAFETY: `name_w` is a valid NUL-terminated UTF-16 string.
                #[allow(unsafe_code)]
                let rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(ZurvanError::Other(format!(
                        "RegDeleteValueW('{name}') failed with Win32 error {rc}"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
impl WindowsProxyStore for NativeWindowsProxyStore {
    fn read_snapshot(&self) -> Result<WindowsProxySnapshot> {
        use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey};

        let hkey = Self::open_key(KEY_READ)?;
        let res = (|| {
            Ok(WindowsProxySnapshot {
                proxy_enable: Self::read_dword(hkey, "ProxyEnable")?,
                proxy_server: Self::read_sz(hkey, "ProxyServer")?,
                proxy_override: Self::read_sz(hkey, "ProxyOverride")?,
            })
        })();
        // SAFETY: `hkey` was opened by `RegOpenKeyExW` and is closed exactly once.
        #[allow(unsafe_code)]
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        res
    }

    fn write_snapshot(&self, snap: &WindowsProxySnapshot) -> Result<()> {
        use windows_sys::Win32::System::Registry::{KEY_WRITE, RegCloseKey};

        let hkey = Self::open_key(KEY_WRITE)?;
        let res = (|| {
            Self::set_or_delete_dword(hkey, "ProxyEnable", snap.proxy_enable)?;
            Self::set_or_delete_sz(hkey, "ProxyServer", snap.proxy_server.as_deref())?;
            Self::set_or_delete_sz(hkey, "ProxyOverride", snap.proxy_override.as_deref())?;
            Ok(())
        })();
        // SAFETY: `hkey` was opened by `RegOpenKeyExW` and is closed exactly once.
        #[allow(unsafe_code)]
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        res
    }

    fn broadcast_refresh(&self) -> Result<()> {
        use windows_sys::Win32::Networking::WinInet::{
            INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
        };

        // SAFETY: Passing NULL HINTERNET + NULL buffer + 0 length is the documented WinINet
        // invocation for broadcasting system-wide proxy setting changes.
        #[allow(unsafe_code)]
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null(),
                0,
            );
        }
        Ok(())
    }
}

/// Callback executing a [`SysProxyCommand`].
pub type SysProxyExecutor = Arc<dyn Fn(&SysProxyCommand) -> Result<()> + Send + Sync>;

struct WindowsRestoreState {
    store: Arc<dyn WindowsProxyStore>,
    previous: WindowsProxySnapshot,
}

/// RAII guard that enables the OS system proxy and guarantees restoration on drop.
pub struct SystemProxyGuard {
    backend: SystemProxyBackend,
    disable_cmds: Mutex<Vec<SysProxyCommand>>,
    executor: SysProxyExecutor,
    windows_restore: Mutex<Option<WindowsRestoreState>>,
}

impl std::fmt::Debug for SystemProxyGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemProxyGuard")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl SystemProxyGuard {
    /// Enable the system proxy using the host's detected desktop backend.
    pub fn enable(cfg: &SystemProxyConfig) -> Result<Self> {
        let backend = SystemProxyBackend::detect();
        if backend == SystemProxyBackend::Unsupported {
            return Err(ZurvanError::Other(
                "no supported desktop system proxy backend detected (expected Windows WinINet, GNOME gsettings, KDE kwriteconfig, or macOS networksetup)".into(),
            ));
        }

        #[cfg(windows)]
        if backend == SystemProxyBackend::Windows {
            let guard = Self::enable_windows_with_store(cfg, Arc::new(NativeWindowsProxyStore))?;
            info!(
                ?backend,
                host = %cfg.host,
                http_port = cfg.http_port,
                socks_port = cfg.socks_port,
                "Windows system proxy enabled"
            );
            return Ok(guard);
        }

        #[cfg(target_os = "macos")]
        if backend == SystemProxyBackend::MacOs {
            let service = detect_macos_active_service().unwrap_or_else(|_| "Wi-Fi".to_owned());
            let prev = read_macos_system_proxy(&service).unwrap_or_else(|_| MacOsProxySnapshot {
                service: service.clone(),
                ..MacOsProxySnapshot::default()
            });
            let enable_cmds = build_macos_enable_commands(&service, cfg);
            let restore_cmds = build_macos_restore_commands(&prev);
            let exec: SysProxyExecutor = Arc::new(run_sysproxy_command);
            for cmd in &enable_cmds {
                debug!(program = %cmd.program, args = ?cmd.args, "applying macOS system proxy");
                if let Err(err) = (exec)(cmd) {
                    warn!(error = %err, "macOS system proxy setup failed; rolling back");
                    for rb in &restore_cmds {
                        let _ = (exec)(rb);
                    }
                    return Err(err);
                }
            }
            info!(
                ?backend,
                service = %service,
                host = %cfg.host,
                http_port = cfg.http_port,
                socks_port = cfg.socks_port,
                "macOS system proxy enabled"
            );
            return Ok(Self {
                backend,
                disable_cmds: Mutex::new(restore_cmds),
                executor: exec,
                windows_restore: Mutex::new(None),
            });
        }

        let exec: SysProxyExecutor = Arc::new(run_sysproxy_command);
        let guard = Self::enable_with(backend, cfg, exec)?;
        info!(
            ?backend,
            host = %cfg.host,
            http_port = cfg.http_port,
            socks_port = cfg.socks_port,
            "system proxy enabled"
        );
        Ok(guard)
    }

    #[cfg(any(windows, test))]
    fn enable_windows_with_store(
        cfg: &SystemProxyConfig,
        store: Arc<dyn WindowsProxyStore>,
    ) -> Result<Self> {
        let previous = store.read_snapshot()?;
        let desired = WindowsProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some(format_windows_proxy_server(cfg)),
            proxy_override: Some(format_windows_proxy_override(&cfg.bypass)),
        };
        if let Err(err) = store.write_snapshot(&desired) {
            warn!(error = %err, "Windows system proxy registry write failed; rolling back");
            let _ = store.write_snapshot(&previous);
            let _ = store.broadcast_refresh();
            return Err(err);
        }
        let _ = store.broadcast_refresh();

        Ok(Self {
            backend: SystemProxyBackend::Windows,
            disable_cmds: Mutex::new(Vec::new()),
            executor: Arc::new(|_| Ok(())),
            windows_restore: Mutex::new(Some(WindowsRestoreState { store, previous })),
        })
    }

    /// Enable the system proxy using a custom backend and command executor (for testing).
    pub fn enable_with(
        backend: SystemProxyBackend,
        cfg: &SystemProxyConfig,
        executor: SysProxyExecutor,
    ) -> Result<Self> {
        let (enable_cmds, disable_cmds) = build_system_proxy_plan(backend, cfg);
        for cmd in &enable_cmds {
            debug!(program = %cmd.program, args = ?cmd.args, "applying system proxy setting");
            if let Err(err) = (executor)(cmd) {
                warn!(error = %err, "system proxy setup failed; rolling back");
                for rb in &disable_cmds {
                    let _ = (executor)(rb);
                }
                return Err(err);
            }
        }
        Ok(Self {
            backend,
            disable_cmds: Mutex::new(disable_cmds),
            executor,
            windows_restore: Mutex::new(None),
        })
    }

    /// Active desktop backend.
    pub const fn backend(&self) -> SystemProxyBackend {
        self.backend
    }

    /// Restore the OS system proxy immediately (idempotent).
    pub fn restore_now(&self) {
        if let Ok(mut win_slot) = self.windows_restore.lock()
            && let Some(state) = win_slot.take()
        {
            debug!("restoring Windows system proxy registry snapshot");
            if let Err(err) = state.store.write_snapshot(&state.previous) {
                warn!(error = %err, "failed to restore Windows system proxy registry values");
            }
            if let Err(err) = state.store.broadcast_refresh() {
                warn!(error = %err, "failed to broadcast WinINet proxy refresh");
            }
        }

        if let Ok(mut cmds) = self.disable_cmds.lock() {
            for cmd in cmds.drain(..) {
                debug!(program = %cmd.program, args = ?cmd.args, "restoring system proxy");
                if let Err(err) = (self.executor)(&cmd) {
                    warn!(error = %err, "failed to restore system proxy");
                }
            }
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

fn run_sysproxy_command(cmd: &SysProxyCommand) -> Result<()> {
    let output = Command::new(&cmd.program)
        .args(&cmd.args)
        .output()
        .map_err(ZurvanError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ZurvanError::Other(format!(
            "system proxy command '{} {}' failed: {}",
            cmd.program,
            cmd.args.join(" "),
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct MockWindowsStore {
        state: Mutex<WindowsProxySnapshot>,
        refreshes: AtomicUsize,
    }

    impl MockWindowsStore {
        fn new(initial: WindowsProxySnapshot) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(initial),
                refreshes: AtomicUsize::new(0),
            })
        }

        fn current(&self) -> WindowsProxySnapshot {
            self.state.lock().unwrap().clone()
        }
    }

    impl WindowsProxyStore for MockWindowsStore {
        fn read_snapshot(&self) -> Result<WindowsProxySnapshot> {
            Ok(self.current())
        }

        fn write_snapshot(&self, snap: &WindowsProxySnapshot) -> Result<()> {
            *self.state.lock().unwrap() = snap.clone();
            Ok(())
        }

        fn broadcast_refresh(&self) -> Result<()> {
            self.refreshes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn windows_proxy_server_and_override_formatting() {
        let mixed = SystemProxyConfig::local_mixed("127.0.0.1", 1080);
        assert_eq!(format_windows_proxy_server(&mixed), "127.0.0.1:1080");

        let split = SystemProxyConfig {
            host: "127.0.0.1".to_owned(),
            http_port: 8080,
            socks_port: 1080,
            bypass: mixed.bypass.clone(),
        };
        assert_eq!(
            format_windows_proxy_server(&split),
            "http=127.0.0.1:8080;https=127.0.0.1:8080;socks=127.0.0.1:1080"
        );

        let override_str = format_windows_proxy_override(&mixed.bypass);
        assert!(override_str.starts_with("localhost;127.*;10.*;172.16.*;"));
        assert!(override_str.contains("172.31.*"));
        assert!(override_str.contains("192.168.*"));
        assert!(override_str.ends_with(";<local>"));
        assert!(!override_str.contains("::1"));
    }

    #[test]
    fn windows_sysproxy_guard_snapshots_applies_and_restores_exact_state() {
        let initial = WindowsProxySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: Some("corp.internal;<local>".to_owned()),
        };
        let store = MockWindowsStore::new(initial.clone());
        let cfg = SystemProxyConfig::local_mixed("127.0.0.1", 1080);

        {
            let guard =
                SystemProxyGuard::enable_windows_with_store(&cfg, Arc::clone(&store) as _).unwrap();
            assert_eq!(guard.backend(), SystemProxyBackend::Windows);
            let active = store.current();
            assert_eq!(active.proxy_enable, Some(1));
            assert_eq!(active.proxy_server.as_deref(), Some("127.0.0.1:1080"));
            assert!(
                active
                    .proxy_override
                    .as_deref()
                    .unwrap()
                    .contains("<local>")
            );
            assert_eq!(store.refreshes.load(Ordering::Relaxed), 1);
        }

        // Drop restores exact initial state (including deleting ProxyServer = None) and broadcasts refresh.
        assert_eq!(store.current(), initial);
        assert_eq!(store.refreshes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn macos_hardware_ports_and_snapshot_restore_commands() {
        let hw_sample = "\
Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: aa:bb:cc:dd:ee:01

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:02
";
        assert_eq!(
            parse_macos_hardware_ports(hw_sample, "en0").as_deref(),
            Some("Wi-Fi")
        );
        assert_eq!(
            parse_macos_hardware_ports(hw_sample, "en5").as_deref(),
            Some("USB 10/100/1000 LAN")
        );

        let svc_sample = "\
An asterisk (*) denotes that a network service is disabled.
*Bluetooth PAN
Wi-Fi
USB 10/100/1000 LAN
";
        assert_eq!(
            parse_macos_network_services(svc_sample),
            vec!["Wi-Fi".to_owned(), "USB 10/100/1000 LAN".to_owned()]
        );

        let q = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
        let ep = parse_macos_proxy_query(q);
        assert_eq!(
            ep,
            MacOsProxyEndpoint {
                enabled: true,
                server: "127.0.0.1".to_owned(),
                port: 7890,
            }
        );

        let snap = MacOsProxySnapshot {
            service: "USB 10/100/1000 LAN".to_owned(),
            http: ep,
            https: MacOsProxyEndpoint::default(),
            socks: MacOsProxyEndpoint::default(),
            bypass_domains: vec!["corp.local".to_owned()],
        };
        let restore = build_macos_restore_commands(&snap);
        assert!(
            restore.iter().any(|c| {
                c.args == ["-setwebproxy", "USB 10/100/1000 LAN", "127.0.0.1", "7890"]
            })
        );
        assert!(
            restore
                .iter()
                .any(|c| { c.args == ["-setsecurewebproxystate", "USB 10/100/1000 LAN", "off"] })
        );
        assert!(restore.iter().any(|c| {
            c.args
                == [
                    "-setproxybypassdomains",
                    "USB 10/100/1000 LAN",
                    "corp.local",
                ]
        }));
    }
}
