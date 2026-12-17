//! Services list and PID-to-service mapping via `sc.exe queryex`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub pid: Option<u32>,
}

#[cfg(windows)]
pub fn list_services() -> Vec<ServiceInfo> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = match std::process::Command::new("sc.exe")
        .args(["queryex", "type=", "service", "state=", "all"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    let mut cur = ServiceInfo {
        name: String::new(),
        display_name: String::new(),
        state: String::new(),
        pid: None,
    };
    let flush = |cur: &mut ServiceInfo, out: &mut Vec<ServiceInfo>| {
        if !cur.name.is_empty() {
            out.push(cur.clone());
        }
        cur.name.clear();
        cur.display_name.clear();
        cur.state.clear();
        cur.pid = None;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("service_name:") {
            flush(&mut cur, &mut out);
            cur.name = trimmed
                .split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
        } else if lower.starts_with("display_name:") {
            cur.display_name = trimmed
                .split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
        } else if trimmed.starts_with("STATE") || trimmed.starts_with("СОСТОЯНИЕ") {
            // STATE              : 4  RUNNING
            if let Some((_, v)) = trimmed.split_once(':') {
                let v = v.trim();
                cur.state = v.split_whitespace().last().unwrap_or("").to_string();
            }
        } else if lower.starts_with("pid") || trimmed.starts_with("ИДЕНТИФИКАТОР ПРОЦЕССА") {
            if let Some((_, v)) = trimmed.split_once(':') {
                cur.pid = v.trim().parse::<u32>().ok();
            }
        }
    }
    flush(&mut cur, &mut out);
    out
}

#[cfg(not(windows))]
pub fn list_services() -> Vec<ServiceInfo> {
    Vec::new()
}

pub fn services_by_pid(services: &[ServiceInfo]) -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    for s in services {
        if let Some(pid) = s.pid {
            if pid != 0 {
                map.entry(pid).or_default().push(s.name.clone());
            }
        }
    }
    map
}
