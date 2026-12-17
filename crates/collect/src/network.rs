//! Network connections per PID (TCP) via `netstat -ano`.

use rustram_core::ConnectionInfo;
use std::collections::HashMap;

/// Map PID -> list of TCP connections.
#[cfg(windows)]
pub fn connections_by_pid() -> HashMap<u32, Vec<ConnectionInfo>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut map: HashMap<u32, Vec<ConnectionInfo>> = HashMap::new();
    let output = match std::process::Command::new("netstat")
        .args(["-ano"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(_) => return map,
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto = cols[0].to_lowercase();
        if proto != "tcp" && proto != "tcpv6" && proto != "tcp6" {
            continue;
        }
        // TCP  local  remote  state  pid
        if cols.len() >= 5 {
            if let Ok(pid) = cols[cols.len() - 1].parse::<u32>() {
                let state = if cols.len() >= 5 {
                    cols[cols.len() - 2].to_string()
                } else {
                    String::new()
                };
                let conn = ConnectionInfo {
                    protocol: if proto.starts_with("tcp6") || proto == "tcpv6" {
                        "TCPv6".into()
                    } else {
                        "TCP".into()
                    },
                    local: cols[1].to_string(),
                    remote: cols[2].to_string(),
                    state,
                };
                map.entry(pid).or_default().push(conn);
            }
        }
    }
    map
}

#[cfg(not(windows))]
pub fn connections_by_pid() -> HashMap<u32, Vec<ConnectionInfo>> {
    HashMap::new()
}
