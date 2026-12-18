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

/// Scheduled tasks: task name and the program it runs.
/// Uses PowerShell with UTF-8 output to avoid console codepage issues with
/// localized `schtasks` headers. Best-effort: empty list on failure.
#[cfg(windows)]
pub fn list_tasks() -> Vec<(String, String)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $t=$_; $a=$t.Actions | Where-Object { $_.Execute } | Select-Object -First 1; if ($a) { Write-Output (($t.TaskPath + $t.TaskName) + [char]9 + $a.Execute) } }";
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let mut out = Vec::new();
    if let Ok(o) = output {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}').trim();
            if line.is_empty() {
                continue;
            }
            if let Some((name, exe)) = line.split_once('\t') {
                let name = name.trim();
                let exe = exe.trim();
                if !name.is_empty() && !exe.is_empty() {
                    out.push((name.to_string(), exe.to_string()));
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn list_tasks() -> Vec<(String, String)> {
    Vec::new()
}

#[allow(dead_code)]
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
