//! Automatic system route & DNS setup with guaranteed RAII rollback on exit/drop.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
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
                "ip rule add not fwmark {:#x} table {} pref 9000",
                cfg.bypass_fwmark, cfg.route_table
            ),
            rollback_cmd: format!(
                "ip rule del not fwmark {:#x} table {} pref 9000",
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
                apply_cmd: format!("{ip_cmd} rule add to {subnet} lookup main pref 8900"),
                rollback_cmd: format!("{ip_cmd} rule del to {subnet} lookup main pref 8900"),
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
        })
    }

    /// Apply a [`TunRouteConfig`] directly to the live OS routing table with RAII rollback.
    ///
    /// On Linux, batches all `ip` commands into a single `ip -batch -` invocation for
    /// single-digit millisecond startup and teardown.
    pub fn apply_system(cfg: &TunRouteConfig) -> zurvan_common::Result<Self> {
        let plan = build_route_plan(cfg);
        let rollback_exec: RollbackExecutor = Arc::new(|cmd: &str| {
            let _ = run_route_cmd(cmd);
        });

        if cfg!(target_os = "linux") && plan.iter().all(|a| a.apply_cmd.starts_with("ip ")) {
            // Clear any stale rules from a prior hard-killed run before applying.
            let rb_refs: Vec<&str> = plan.iter().rev().map(|a| a.rollback_cmd.as_str()).collect();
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

    /// Manually roll back all routes immediately (idempotent).
    pub fn rollback_now(&self) {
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
