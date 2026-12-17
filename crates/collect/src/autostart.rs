//! Autostart entries: registry Run keys and Startup folders.

use rustram_core::now_ts;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AutostartEntry {
    pub hive: String, // HKLM | HKCU | StartupDir
    pub key: String,
    pub value_name: String,
    pub command: String,
    pub exe_path: Option<String>,
    pub exe_name: Option<String>,
}

pub fn parse_exe_from_command(cmd: &str) -> (Option<String>, Option<String>) {
    let cmd = cmd.trim();
    let exe = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next().map(|s| s.to_string())
    } else {
        // unquoted: take up to ".exe" if present, else first token
        let lower = cmd.to_lowercase();
        if let Some(pos) = lower.find(".exe") {
            Some(cmd[..pos + 4].to_string())
        } else {
            cmd.split_whitespace().next().map(|s| s.to_string())
        }
    };
    let exe = exe.map(|e| e.trim().to_string()).filter(|e| !e.is_empty());
    let name = exe.as_ref().and_then(|e| {
        PathBuf::from(e)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
    });
    (exe, name)
}

#[cfg(windows)]
pub fn list_autostart() -> Vec<AutostartEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let keys = [
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKCU", HKEY_CURRENT_USER, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ];
    for (hive, root, key_path) in keys {
        if let Ok(key) = RegKey::predef(root).open_subkey(key_path) {
            for value in key.enum_values().flatten() {
                let (name, val) = value;
                let command = match &val {
                    winreg::RegValue { bytes, vtype } => {
                        if *vtype == winreg::enums::REG_SZ || *vtype == winreg::enums::REG_EXPAND_SZ {
                            let units: Vec<u16> = bytes
                                .chunks_exact(2)
                                .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                                .take_while(|u| *u != 0)
                                .collect();
                            String::from_utf16_lossy(&units)
                        } else {
                            continue;
                        }
                    }
                };
                let expanded = if command.contains('%') {
                    expand_env_vars(&command)
                } else {
                    command.clone()
                };
                let (exe_path, exe_name) = parse_exe_from_command(&expanded);
                out.push(AutostartEntry {
                    hive: hive.to_string(),
                    key: key_path.to_string(),
                    value_name: name,
                    command: expanded,
                    exe_path,
                    exe_name,
                });
            }
        }
    }

    // Startup folders
    let dirs: Vec<(String, PathBuf)> = vec![
        (
            "StartupDir".into(),
            PathBuf::from(std::env::var("APPDATA").unwrap_or_default())
                .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        ),
        (
            "StartupDir".into(),
            PathBuf::from(std::env::var("ProgramData").unwrap_or_default())
                .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        ),
    ];
    for (hive, dir) in dirs {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    if name.to_lowercase() == "desktop.ini" {
                        continue;
                    }
                    out.push(AutostartEntry {
                        hive: hive.clone(),
                        key: dir.to_string_lossy().to_string(),
                        value_name: name.clone(),
                        command: path.to_string_lossy().to_string(),
                        exe_path: Some(path.to_string_lossy().to_string()),
                        exe_name: Some(name),
                    });
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn list_autostart() -> Vec<AutostartEntry> {
    Vec::new()
}

pub fn expand_env_vars(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|c| *c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if let Ok(val) = std::env::var(&name) {
                    out.push_str(&val);
                    i = i + 1 + end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Match autostart entries to a process by exe path or exe name.
pub fn matching_autostart(
    entries: &[AutostartEntry],
    exe: Option<&str>,
    name: &str,
) -> Vec<String> {
    let exe_l = exe.unwrap_or("").replace('/', "\\").to_lowercase();
    let name_l = name.to_lowercase();
    let mut hits = Vec::new();
    for e in entries {
        let cmd_l = e.command.replace('/', "\\").to_lowercase();
        let by_path = !exe_l.is_empty()
            && e.exe_path
                .as_deref()
                .map(|p| p.replace('/', "\\").to_lowercase() == exe_l)
                .unwrap_or(false);
        let by_name = e
            .exe_name
            .as_deref()
            .map(|n| n.to_lowercase() == name_l)
            .unwrap_or(false)
            || cmd_l.contains(&format!("\\{}", name_l))
            || cmd_l == name_l;
        if by_path || by_name {
            hits.push(e.value_name.clone());
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// Scheduled tasks: best-effort parse of `schtasks /query /fo csv /v`.
#[cfg(windows)]
pub fn list_tasks() -> Vec<(String, String)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = match std::process::Command::new("schtasks")
        .args(["/query", "/fo", "csv", "/v"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines();
    let header = match lines.next() {
        Some(h) => parse_csv_line(h),
        None => return Vec::new(),
    };
    let idx_name = header.iter().position(|h| {
        let l = h.to_lowercase();
        l.contains("taskname") || l.contains("имя задачи")
    });
    let idx_run = header.iter().position(|h| {
        let l = h.to_lowercase();
        l.contains("task to run") || l.contains("задача для запуска") || l.contains("действие")
    });
    let (idx_name, idx_run) = match (idx_name, idx_run) {
        (Some(a), Some(b)) => (a, b),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in lines {
        let cols = parse_csv_line(line);
        if cols.len() <= idx_name.max(idx_run) {
            continue;
        }
        let name = cols[idx_name].trim().to_string();
        let run = cols[idx_run].trim().to_string();
        if !name.is_empty() && !run.is_empty() && run.to_lowercase() != "n/a" && run.to_lowercase() != "не применимо" {
            let (exe, _) = parse_exe_from_command(&run);
            if let Some(exe) = exe {
                out.push((name, exe));
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn list_tasks() -> Vec<(String, String)> {
    Vec::new()
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

pub fn matching_tasks(tasks: &[(String, String)], exe: Option<&str>, name: &str) -> Vec<String> {
    let exe_l = exe.unwrap_or("").replace('/', "\\").to_lowercase();
    let name_l = name.to_lowercase();
    let mut out = Vec::new();
    for (task, task_exe) in tasks {
        let te = task_exe.replace('/', "\\").to_lowercase();
        if (!exe_l.is_empty() && te == exe_l)
            || PathBuf::from(&te)
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase() == name_l)
                .unwrap_or(false)
        {
            out.push(task.clone());
        }
    }
    out.truncate(5);
    out
}

/// Unix timestamp helper (kept local to avoid cross-crate coupling).
#[allow(dead_code)]
pub fn ts_now() -> i64 {
    now_ts()
}
