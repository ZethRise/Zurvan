//! Desktop OS System Proxy controller (GNOME, KDE Plasma, macOS) with guaranteed RAII restore.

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
    /// No supported desktop proxy backend detected.
    Unsupported,
}

impl SystemProxyBackend {
    /// Detect the active desktop proxy backend on this host.
    pub fn detect() -> Self {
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
            let http_port = cfg.http_port.to_string();
            let socks_port = cfg.socks_port.to_string();
            let enable = vec![
                SysProxyCommand::new(
                    "networksetup",
                    ["-setwebproxy", "Wi-Fi", &cfg.host, &http_port],
                ),
                SysProxyCommand::new(
                    "networksetup",
                    ["-setsecurewebproxy", "Wi-Fi", &cfg.host, &http_port],
                ),
                SysProxyCommand::new(
                    "networksetup",
                    ["-setsocksfirewallproxy", "Wi-Fi", &cfg.host, &socks_port],
                ),
            ];
            let disable = vec![
                SysProxyCommand::new("networksetup", ["-setwebproxystate", "Wi-Fi", "off"]),
                SysProxyCommand::new("networksetup", ["-setsecurewebproxystate", "Wi-Fi", "off"]),
                SysProxyCommand::new(
                    "networksetup",
                    ["-setsocksfirewallproxystate", "Wi-Fi", "off"],
                ),
            ];
            (enable, disable)
        }
        SystemProxyBackend::Unsupported => (Vec::new(), Vec::new()),
    }
}

/// Callback executing a [`SysProxyCommand`].
pub type SysProxyExecutor = Arc<dyn Fn(&SysProxyCommand) -> Result<()> + Send + Sync>;

/// RAII guard that enables the OS system proxy and guarantees restoration on drop.
pub struct SystemProxyGuard {
    backend: SystemProxyBackend,
    disable_cmds: Mutex<Vec<SysProxyCommand>>,
    executor: SysProxyExecutor,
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
                "no supported desktop system proxy backend detected (expected GNOME gsettings, KDE kwriteconfig, or macOS networksetup)".into(),
            ));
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
        })
    }

    /// Active desktop backend.
    pub const fn backend(&self) -> SystemProxyBackend {
        self.backend
    }

    /// Restore the OS system proxy immediately (idempotent).
    pub fn restore_now(&self) {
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
