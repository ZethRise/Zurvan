//! Platform socket-to-process attribution (Linux `/proc` lookup).

use std::net::SocketAddr;

use zurvan_common::Network;

/// Process identity attributed to a local socket connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Resolves the owning local process (`pid`, `uid`, `name`) for `local_addr` on Linux via `/proc`.
///
/// Returns `None` on non-Linux platforms or when permissions/timing prevent attribution.
pub fn lookup_process_by_socket(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        linux_lookup(local_addr, network)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (local_addr, network);
        None
    }
}

#[cfg(target_os = "linux")]
fn linux_lookup(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    let table_path = match (network, local_addr.is_ipv6()) {
        (Network::Tcp, false) => "/proc/net/tcp",
        (Network::Tcp, true) => "/proc/net/tcp6",
        (Network::Udp, false) => "/proc/net/udp",
        (Network::Udp, true) => "/proc/net/udp6",
    };

    let target_port_hex = format!("{:04X}", local_addr.port());
    let content = std::fs::read_to_string(table_path).ok()?;
    let mut matched_inode: Option<(u64, u32)> = None;

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((_, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        if !port_hex.eq_ignore_ascii_case(&target_port_hex) {
            continue;
        }
        let Ok(uid) = cols[7].parse::<u32>() else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode > 0 {
            matched_inode = Some((inode, uid));
            break;
        }
    }

    let (inode, uid) = matched_inode?;
    let expected_link = format!("socket:[{inode}]");

    let proc_entries = std::fs::read_dir("/proc").ok()?;
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.to_str() == Some(expected_link.as_str())
            {
                let comm = std::fs::read_to_string(entry.path().join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let exe_path = std::fs::read_link(entry.path().join("exe"))
                    .ok()
                    .and_then(|p| p.to_str().map(str::to_owned));
                return Some(ProcessInfo {
                    pid,
                    uid,
                    name: comm,
                    exe_path,
                });
            }
        }
    }
    None
}
