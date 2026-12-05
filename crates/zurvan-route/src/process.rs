//! Platform socket-to-process attribution (Linux `/proc` and Windows IP Helper API).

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

/// Resolves the owning local process (`pid`, `uid`, `name`) for `local_addr` on Linux (`/proc`)
/// and Windows (`GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`).
///
/// Returns `None` on unsupported platforms or when permissions/timing prevent attribution.
pub fn lookup_process_by_socket(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        linux_lookup(local_addr, network)
    }
    #[cfg(target_os = "windows")]
    {
        windows_lookup(local_addr, network)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (local_addr, network);
        None
    }
}

/// Extract the lowercase-preserving executable basename from a Windows path
/// (e.g. `C:\Program Files\Google\Chrome\Application\chrome.exe` -> `chrome.exe`).
#[cfg(any(target_os = "windows", test))]
fn extract_windows_basename(exe_path: &str) -> String {
    exe_path
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(exe_path)
        .to_owned()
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

#[cfg(target_os = "windows")]
fn windows_lookup(local_addr: SocketAddr, network: Network) -> Option<ProcessInfo> {
    let pid = match (network, local_addr) {
        (Network::Tcp, SocketAddr::V4(v4)) => lookup_tcp_v4_pid(*v4.ip(), v4.port())?,
        (Network::Tcp, SocketAddr::V6(v6)) => lookup_tcp_v6_pid(*v6.ip(), v6.port())?,
        (Network::Udp, SocketAddr::V4(v4)) => lookup_udp_v4_pid(*v4.ip(), v4.port())?,
        (Network::Udp, SocketAddr::V6(v6)) => lookup_udp_v6_pid(*v6.ip(), v6.port())?,
    };
    let exe_path = query_process_image_path(pid);
    let name = exe_path
        .as_deref()
        .map_or_else(|| format!("pid-{pid}"), extract_windows_basename);
    Some(ProcessInfo {
        pid,
        uid: 0,
        name,
        exe_path,
    })
}

#[cfg(target_os = "windows")]
fn port_from_win_dword(raw_port: u32) -> u16 {
    u16::from_be((raw_port & 0xFFFF) as u16)
}

#[cfg(target_os = "windows")]
fn fetch_iphlp_table<F>(mut call: F) -> Option<Vec<u8>>
where
    F: FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

    let mut size: u32 = 0;
    let rc = call(std::ptr::null_mut(), &raw mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
        return None;
    }
    if size == 0 {
        return None;
    }

    for _ in 0..3 {
        let mut buf = vec![0_u8; size as usize];
        let rc = call(buf.as_mut_ptr().cast::<core::ffi::c_void>(), &raw mut size);
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn lookup_tcp_v4_pid(local_ip: std::net::Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let buf = fetch_iphlp_table(|ptr, size| {
        // SAFETY: `ptr` is null (size query) or points to a writable buffer of `*size` bytes.
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: Bounds verified above; `read_unaligned` safely reads the packed C struct.
        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_TCPROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.dwLocalAddr == target_ip {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_tcp_v6_pid(local_ip: std::net::Ipv6Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let buf = fetch_iphlp_table(|ptr, size| {
        // SAFETY: `ptr` is null (size query) or points to a writable buffer of `*size` bytes.
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let target_octets = local_ip.octets();
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: Bounds verified above; `read_unaligned` safely reads the C struct.
        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_TCP6ROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.ucLocalAddr == target_octets {
                return Some(row.dwOwningPid);
            }
            if row.ucLocalAddr == [0_u8; 16] {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_udp_v4_pid(local_ip: std::net::Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let buf = fetch_iphlp_table(|ptr, size| {
        // SAFETY: `ptr` is null (size query) or points to a writable buffer of `*size` bytes.
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedUdpTable(ptr, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: Bounds verified above; `read_unaligned` safely reads the C struct.
        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_UDPROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.dwLocalAddr == target_ip {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn lookup_udp_v6_pid(local_ip: std::net::Ipv6Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let buf = fetch_iphlp_table(|ptr, size| {
        // SAFETY: `ptr` is null (size query) or points to a writable buffer of `*size` bytes.
        #[allow(unsafe_code)]
        unsafe {
            GetExtendedUdpTable(ptr, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)
        }
    })?;

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let target_octets = local_ip.octets();
    let mut fallback_pid = None;

    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: Bounds verified above; `read_unaligned` safely reads the C struct.
        #[allow(unsafe_code)]
        let row = unsafe {
            buf.as_ptr()
                .add(offset)
                .cast::<MIB_UDP6ROW_OWNER_PID>()
                .read_unaligned()
        };
        if port_from_win_dword(row.dwLocalPort) == local_port {
            if row.ucLocalAddr == target_octets {
                return Some(row.dwOwningPid);
            }
            if row.ucLocalAddr == [0_u8; 16] {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

#[cfg(target_os = "windows")]
fn query_process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    if pid == 0 {
        return None;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
    #[allow(unsafe_code)]
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf = [0_u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `handle` is valid and `buf` has capacity `len` UTF-16 code units.
    #[allow(unsafe_code)]
    let ok = unsafe {
        let res = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len);
        let _ = CloseHandle(handle);
        res
    };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_basename_extraction_handles_backslashes_and_slashes() {
        assert_eq!(
            extract_windows_basename(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            "chrome.exe"
        );
        assert_eq!(
            extract_windows_basename("C:/Users/Alice/AppData/Local/Discord/Discord.exe"),
            "Discord.exe"
        );
        assert_eq!(extract_windows_basename("curl.exe"), "curl.exe");
    }
}
