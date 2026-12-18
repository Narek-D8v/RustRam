//! Full Windows startup inventory: registry (Run/RunOnce/policies), Startup
//! folders, scheduled tasks, services (Auto / Delayed Auto) and UWP StartupTask.
//! Each entry gets parsed quiet flags, signature/hash, running-process link,
//! risk/cost classification and duplicate info.

use crate::autostart::expand_env_vars;
use rustram_core::model::ProcessInfo;
use rustram_core::Store;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct StartupEntry {
    pub id: String,
    pub source: String,       // registry | startup_folder | task | service | uwp | approved
    pub source_label: String, // human label: "реестр HKLM · RunOnce"
    pub hive: String,
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub command: String,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub exe_name: Option<String>,
    #[serde(default)]
    pub args: String,
    #[serde(default)]
    pub quiet_flags: Vec<String>,
    #[serde(default)]
    pub quiet_reason: Option<String>,
    pub state: String, // enabled | disabled
    #[serde(default)]
    pub start_type: Option<String>,
    #[serde(default)]
    pub triggers: Vec<String>,
    pub path_exists: bool,
    pub signed: bool,
    pub signature_valid: bool,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    pub running: bool,
    #[serde(default)]
    pub running_pids: Vec<u32>,
    pub group_private_bytes: u64,
    pub group_working_set: u64,
    pub group_cpu: f32,
    pub risk: String, // safe | caution | protected | suspicious
    pub risk_reason: String,
    pub role: String, // system | browser | messenger | updater | utility | game | unknown
    #[serde(default)]
    pub duplicate_group: Option<String>,
    pub can_disable: bool,
    pub delay_supported: bool,
}

impl StartupEntry {
    pub fn is_disabled(&self) -> bool {
        self.state == "disabled"
    }
}

/// Parse executable path from a command line (quoted or unquoted).
pub fn split_command(command: &str) -> (Option<String>, String) {
    let cmd = command.trim();
    if cmd.is_empty() {
        return (None, String::new());
    }
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let exe = rest[..end].trim().to_string();
            let args = rest[end + 1..].trim().to_string();
            return (Some(exe).filter(|e| !e.is_empty()), args);
        }
    }
    let lower = cmd.to_lowercase();
    if let Some(pos) = lower.find(".exe") {
        let exe = cmd[..pos + 4].trim().to_string();
        let args = cmd[pos + 4..].trim().to_string();
        return (Some(exe).filter(|e| !e.is_empty()), args);
    }
    // No .exe: assume the first token (or quoted part) is the program.
    let mut it = cmd.split_whitespace();
    let exe = it.next().map(|s| s.trim_matches('"').to_string());
    let rest = it.collect::<Vec<_>>().join(" ");
    (exe.filter(|e| !e.is_empty()), rest)
}

/// Quiet (background / hidden window) flags: (lowercase token, explanation).
const QUIET_FLAGS: &[(&str, &str)] = &[
    ("--launch-to-tray", "сразу уходит в трей — окна нет, но память занята"),
    ("--no-startup-window", "стартует без окна — работает в фоне"),
    ("-background", "фоновая работа без окна"),
    ("--background", "фоновая работа без окна"),
    ("-bg", "фоновая работа без окна"),
    ("--bg", "фоновая работа без окна"),
    ("autostart", "запуск в фоне при входе в Windows"),
    ("-autostart", "запуск в фоне при входе в Windows"),
    ("--autostart", "запуск в фоне при входе в Windows"),
    ("--minimized", "стартует свёрнутым"),
    ("-minimized", "стартует свёрнутым"),
    ("/min", "стартует свёрнутым"),
    ("--start-minimized", "стартует свёрнутым"),
    ("--launch-minimized", "стартует свёрнутым"),
    ("--hidden", "скрытый запуск без окна"),
    ("-hidden", "скрытый запуск без окна"),
    ("--silent", "тихий запуск без окон"),
    ("-silent", "тихий запуск без окон"),
    ("--tray", "запуск в трей"),
    ("-tray", "запуск в трей"),
    ("--no-window", "запуск без окна"),
    ("--win-session-start", "запуск при входе в сеанс Windows"),
];

/// Find quiet flags in the argument string and return (flags, explanation).
pub fn detect_quiet_flags(args: &str) -> (Vec<String>, Option<String>) {
    let mut flags: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    for raw in args.split_whitespace() {
        let token = raw.trim_matches(|c| c == '"' || c == '\'').to_lowercase();
        let token = token.trim_end_matches(',').to_string();
        if token.is_empty() {
            continue;
        }
        for (pat, why) in QUIET_FLAGS {
            if token == *pat {
                if !flags.iter().any(|f| f == pat) {
                    flags.push((*pat).to_string());
                    parts.push(format!("{} — {}", pat, why));
                }
                break;
            }
        }
    }
    let reason = if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    };
    (flags, reason)
}

fn role_of(name: &str, exe_name: &str, exe_path: &str, command: &str, source: &str) -> &'static str {
    let n = name.to_lowercase();
    let e = exe_name.to_lowercase();
    let p = exe_path.to_lowercase();
    let c = command.to_lowercase();
    let all = format!("{} {} {} {}", n, e, p, c);
    if all.contains("securityhealth")
        || all.contains("rtkauduservice")
        || all.contains("rtkudservice")
    {
        return "system";
    }
    if all.contains("googlechromeautolaunch")
        || all.contains("microsoftedgeautolaunch")
        || e == "chrome.exe"
        || e == "msedge.exe"
        || e == "firefox.exe"
        || e == "brave.exe"
        || e == "opera.exe"
        || e == "browser.exe"
    {
        return "browser";
    }
    // Updaters are checked before messengers: "ZoomUpdateTaskUser" is an
    // updater, not a messenger.
    if n.contains("update") || e.contains("update") || n.contains("updater") {
        return "updater";
    }
    for m in [
        "viber", "telegram", "whatsapp", "skype", "discord", "slack", "zoom", "teams",
        "signal", "element", "icq",
    ] {
        if all.contains(m) {
            return "messenger";
        }
    }
    for u in [
        "update", "updater", "googleupdate", "edgeupdate", "jusched", "adobearm",
        "ccleaner", "npm", "installer",
    ] {
        if n.contains(u) || e.contains(u) {
            return "updater";
        }
    }
    for g in ["roblox", "steam", "epicgames", "battle.net", "gog", "eaapp", "origin"] {
        if all.contains(g) {
            return "game";
        }
    }
    for t in ["lively", "rainmeter", "wallpaper", "translucent", "rtkaudio", "nahimic"] {
        if all.contains(t) {
            return "utility";
        }
    }
    if n.contains("\\microsoft\\windows\\")
        || p.contains("\\windows\\system32\\")
        || p.contains("\\windows\\syswow64\\")
        || (source == "task" && n.starts_with("\\microsoft\\"))
        || (p.is_empty() && n.contains("microsoft"))
    {
        return "system";
    }
    "unknown"
}

fn classify(
    name: &str,
    exe_name: &str,
    exe_path: &str,
    command: &str,
    source: &str,
) -> (String, String, String, bool, bool) {
    let n = name.to_lowercase();
    let e = exe_name.to_lowercase();
    let all = format!("{} {} {}", n, e, command.to_lowercase());
    let role = role_of(name, exe_name, exe_path, command, source).to_string();

    // Hard-coded protection: do not touch these without a strong reason.
    if all.contains("securityhealth") {
        return (
            "protected".into(),
            "компонент Безопасности Windows (Защитник). Не отключайте без причины: может ослабнуть защита системы.".into(),
            role,
            false,
            false,
        );
    }
    if all.contains("rtkauduservice") || all.contains("rtkudservice") {
        return (
            "protected".into(),
            "звуковой драйвер/служба Realtek. Не отключайте без причины: может пропасть звук.".into(),
            role,
            false,
            false,
        );
    }

    // Known-safe user programs: disabling does not hurt Windows.
    if n.contains("robloxplayerbeta") || e == "robloxplayerbeta.exe" {
        return (
            "safe".into(),
            "игровой клиент Roblox. Отключение безопасно для системы; игра запустится вручную.".into(),
            "game".into(),
            true,
            source == "registry",
        );
    }
    if n == "viber" || e == "viber.exe" {
        return (
            "safe".into(),
            "мессенджер Viber. Отключение безопасно; звонки и уведомления не придут, пока не запустите его вручную.".into(),
            "messenger".into(),
            true,
            source == "registry",
        );
    }
    if n.contains("lively") || e.contains("lively") {
        return (
            "safe".into(),
            "обои рабочего стола Lively. Отключение безопасно; обои просто не запустятся сами.".into(),
            "utility".into(),
            true,
            source == "registry",
        );
    }
    if n.starts_with("googlechromeautolaunch") || n.contains("chromeautolaunch") {
        return (
            "safe".into(),
            "тихий автозапуск Google Chrome (флаг --no-startup-window). Отключение безопасно; браузер запустится вручную.".into(),
            "browser".into(),
            true,
            source == "registry",
        );
    }
    if n.starts_with("microsoftedgeautolaunch") || n.contains("edgeautolaunch") {
        return (
            "safe".into(),
            "тихий автозапуск Microsoft Edge. Отключение безопасно; браузер запустится вручную.".into(),
            "browser".into(),
            true,
            source == "registry",
        );
    }
    if n.contains("rainmeter") || e.contains("rainmeter") {
        return (
            "safe".into(),
            "виджеты рабочего стола Rainmeter. Отключение безопасно; виджеты запустятся вручную.".into(),
            "utility".into(),
            true,
            source == "registry" || source == "startup_folder",
        );
    }

    // Services and UWP entries are shown for context; no disable action here.
    if source == "service" {
        let can_delay = false;
        return (
            "caution".into(),
            "системная служба. Не отключайте без причины: может нарушить работу устройства или сети.".into(),
            role,
            false,
            can_delay,
        );
    }
    if source == "uwp" {
        return (
            "caution".into(),
            "задача автозапуска приложения Microsoft Store. Отключается в параметрах приложения или Windows.".into(),
            role,
            false,
            false,
        );
    }

    if role == "system" {
        return (
            "caution".into(),
            "системная задача Windows. Лучше не трогать без причины.".into(),
            role,
            true,
            source == "registry",
        );
    }
    if role == "updater" {
        return (
            "caution".into(),
            "апдейтер. Отключение остановит автоматические обновления программы.".into(),
            role,
            true,
            source == "registry",
        );
    }
    (
        "caution".into(),
        "можно отключить, но программа не будет запускаться при входе в Windows; проверьте, нужна ли она вам.".into(),
        role,
        true,
        source == "registry",
    )
}

#[cfg(windows)]
fn approved_map(root: winreg::HKEY, subkey: &str) -> HashMap<String, bool> {
    use winreg::enums::KEY_READ;
    use winreg::RegKey;
    let mut out = HashMap::new();
    if let Ok(key) = RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ) {
        for v in key.enum_values().flatten() {
            let (name, val) = v;
            // StartupApproved binary: first byte even (02/06) = enabled, odd (03/07) = disabled.
            let disabled = val.bytes.first().map(|b| b & 1 == 1).unwrap_or(false);
            out.insert(name.to_lowercase(), disabled);
        }
    }
    out
}

#[cfg(windows)]
fn read_string_value(val: &winreg::RegValue) -> Option<String> {
    if val.vtype == winreg::enums::REG_SZ || val.vtype == winreg::enums::REG_EXPAND_SZ {
        let units: Vec<u16> = val
            .bytes
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        None
    }
}

#[cfg(windows)]
fn registry_entries() -> Vec<StartupEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let mut out = Vec::new();
    let hklm_approved_run = approved_map(
        HKEY_LOCAL_MACHINE,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
    );
    let hklm_approved_run32 = approved_map(
        HKEY_LOCAL_MACHINE,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32",
    );
    let hkcu_approved_run = approved_map(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
    );
    let hkcu_approved_run32 = approved_map(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32",
    );

    // (hive name, root, key path, label, approved map)
    let keys: Vec<(&str, winreg::HKEY, &str, &str, &HashMap<String, bool>)> = vec![
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "реестр HKLM · Run", &hklm_approved_run),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "реестр HKLM · RunOnce", &hklm_approved_run),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "реестр HKLM · Run (32-bit)", &hklm_approved_run32),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "реестр HKLM · RunOnce (32-bit)", &hklm_approved_run32),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices", "реестр HKLM · RunServices", &hklm_approved_run),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", "реестр HKLM · RunServicesOnce", &hklm_approved_run),
        ("HKLM", HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", "реестр HKLM · Policies\\Run", &hklm_approved_run),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "реестр HKCU · Run", &hkcu_approved_run),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "реестр HKCU · RunOnce", &hkcu_approved_run),
        ("HKCU", HKEY_CURRENT_USER, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "реестр HKCU · Run (32-bit)", &hkcu_approved_run32),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices", "реестр HKCU · RunServices", &hkcu_approved_run),
        ("HKCU", HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", "реестр HKCU · Policies\\Run", &hkcu_approved_run),
    ];

    for (hive, root, key_path, label, approved) in keys {
        if let Ok(key) = RegKey::predef(root).open_subkey_with_flags(key_path, KEY_READ) {
            for value in key.enum_values().flatten() {
                let (name, val) = value;
                let Some(command) = read_string_value(&val) else {
                    continue;
                };
                let expanded = if command.contains('%') {
                    expand_env_vars(&command)
                } else {
                    command.clone()
                };
                let (exe_path, args) = split_command(&expanded);
                let exe_name = exe_path.as_ref().and_then(|p| {
                    Path::new(p)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                });
                let disabled = approved.get(&name.to_lowercase()).copied().unwrap_or(false);
                out.push(StartupEntry {
                    id: format!("registry|{}|{}|{}", hive, key_path, name),
                    source: "registry".into(),
                    source_label: label.to_string(),
                    hive: hive.to_string(),
                    key: key_path.to_string(),
                    name: name.clone(),
                    display_name: None,
                    command: expanded,
                    exe_path,
                    exe_name,
                    args,
                    state: if disabled { "disabled".into() } else { "enabled".into() },
                    ..Default::default()
                });
            }
        }
    }
    out
}

#[cfg(windows)]
fn folder_entries() -> Vec<StartupEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    let mut out = Vec::new();
    let hkcu_approved = approved_map(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
    );
    let hklm_approved = approved_map(
        HKEY_LOCAL_MACHINE,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
    );
    let dirs: Vec<(String, std::path::PathBuf, HashMap<String, bool>)> = vec![
        (
            "HKCU".into(),
            std::path::PathBuf::from(std::env::var("APPDATA").unwrap_or_default())
                .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            hkcu_approved,
        ),
        (
            "HKLM".into(),
            std::path::PathBuf::from(std::env::var("ProgramData").unwrap_or_default())
                .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            hklm_approved,
        ),
    ];
    for (hive, dir, approved) in dirs {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let disabled = approved.get(&file_name.to_lowercase()).copied().unwrap_or(false);
                let command = path.to_string_lossy().to_string();
                // Shortcut targets are not resolved here (no COM); for matching
                // running processes the .lnk stem is also tried as <stem>.exe.
                let exe_name = Some(file_name.clone());
                out.push(StartupEntry {
                    id: format!("folder|{}|{}", hive, file_name),
                    source: "startup_folder".into(),
                    source_label: "папка автозагрузки".into(),
                    // "StartupDir" tells the actions layer to move the file.
                    hive: "StartupDir".into(),
                    key: dir.to_string_lossy().to_string(),
                    name: file_name,
                    display_name: None,
                    command,
                    exe_path: None,
                    exe_name,
                    args: String::new(),
                    state: if disabled { "disabled".into() } else { "enabled".into() },
                    ..Default::default()
                });
            }
        }
    }
    out
}

#[cfg(windows)]
fn task_entries() -> Vec<StartupEntry> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // One line per task: name, execute, arguments, trigger classes, state, author.
    let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $t=$_; $a=$t.Actions | Where-Object { $_.Execute } | Select-Object -First 1; if ($a) { $tr = (($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ','); $ex = [string]$a.Execute; $ar = [string]$a.Arguments; $st = [string]$t.State; $au = [string]$t.Author; Write-Output (($t.TaskPath + $t.TaskName) + [char]9 + $ex + [char]9 + $ar + [char]9 + $tr + [char]9 + $st + [char]9 + $au) } }";
    let output = match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let task_name = cols[0].trim().to_string();
        let execute_raw = cols[1].trim();
        let execute = if execute_raw.contains('%') {
            expand_env_vars(execute_raw)
        } else {
            execute_raw.to_string()
        };
        let arguments = cols[2].trim().to_string();
        let trigger_raw = cols[3].trim();
        let state_raw = cols[4].trim();
        let author = cols.get(5).map(|s| s.trim()).unwrap_or("");
        let mut triggers: Vec<String> = Vec::new();
        for tr in trigger_raw.split(',') {
            let t = tr.trim().to_lowercase();
            if t.is_empty() {
                continue;
            }
            let label = if t.contains("logon") {
                "вход в систему"
            } else if t.contains("boot") {
                "загрузка Windows"
            } else if t.contains("idle") {
                "при простое"
            } else if t.contains("time")
                || t.contains("daily")
                || t.contains("weekly")
                || t.contains("monthly")
                || t.contains("calendar")
            {
                "по расписанию"
            } else if t.contains("registration") {
                "при регистрации"
            } else if t.contains("sessionstate") || t.contains("session") {
                "смена сеанса"
            } else {
                "другое"
            };
            if !triggers.iter().any(|x| x == label) {
                triggers.push(label.to_string());
            }
        }
        let command = if arguments.is_empty() {
            execute.clone()
        } else {
            format!("{} {}", execute, arguments)
        };
        let (exe_path, args) = split_command(&command);
        let exe_name = exe_path.as_ref().and_then(|p| {
            Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        });
        let disabled = state_raw.eq_ignore_ascii_case("disabled");
        out.push(StartupEntry {
            id: format!("task|{}", task_name),
            source: "task".into(),
            source_label: "Планировщик задач".into(),
            hive: String::new(),
            key: task_name.clone(),
            name: task_name,
            display_name: Some(author.to_string()).filter(|s| !s.is_empty()),
            command,
            exe_path,
            exe_name,
            args,
            state: if disabled { "disabled".into() } else { "enabled".into() },
            triggers,
            ..Default::default()
        });
    }
    out
}

#[cfg(windows)]
fn service_entries() -> Vec<StartupEntry> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-CimInstance Win32_Service | ForEach-Object { Write-Output ($_.Name + [char]9 + $_.DisplayName + [char]9 + [string]$_.StartMode + [char]9 + [string][int]$_.DelayedAutoStart + [char]9 + [string]$_.PathName + [char]9 + [string]$_.ProcessId) }";
    let output = match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0].trim().to_string();
        let display = cols[1].trim().to_string();
        let mode = cols[2].trim();
        if !mode.eq_ignore_ascii_case("auto") {
            continue;
        }
        let delayed = cols[3].trim() == "1";
        let path_name_raw = cols[4].trim();
        let path_name = if path_name_raw.contains('%') {
            expand_env_vars(path_name_raw)
        } else {
            path_name_raw.to_string()
        };
        let pid: Option<u32> = cols[5].trim().parse().ok().filter(|p| *p > 0);
        let (exe_path, args) = split_command(&path_name);
        let exe_name = exe_path.as_ref().and_then(|p| {
            Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        });
        out.push(StartupEntry {
            id: format!("service|{}", name),
            source: "service".into(),
            source_label: if delayed {
                "служба · Delayed Auto".into()
            } else {
                "служба · Auto".into()
            },
            hive: String::new(),
            key: name.clone(),
            name: name.clone(),
            display_name: Some(display),
            command: path_name,
            exe_path,
            exe_name,
            args,
            state: "enabled".into(),
            start_type: Some(if delayed { "Delayed Auto".into() } else { "Auto".into() }),
            running_pids: pid.into_iter().collect(),
            ..Default::default()
        });
    }
    out
}

/// UWP / AppX StartupTask entries from AppModel SystemAppData.
#[cfg(windows)]
fn uwp_entries() -> Vec<StartupEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    use winreg::RegKey;
    let mut out = Vec::new();
    let base = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData";
    let root = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(base, KEY_READ) {
        Ok(k) => k,
        Err(_) => return out,
    };
    for pkg in root.enum_keys().flatten() {
        let pkg_key = match root.open_subkey_with_flags(&pkg, KEY_READ) {
            Ok(k) => k,
            Err(_) => continue,
        };
        for task in pkg_key.enum_keys().flatten() {
            let task_key = match pkg_key.open_subkey_with_flags(&task, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let state_val: Option<u32> = task_key.get_value("State").ok();
            let Some(state_val) = state_val else {
                continue;
            };
            // StartupTaskState: 0 Disabled, 1 DisabledByUser, 2 Enabled,
            // 3 DisabledByPolicy, 4 EnabledByPolicy.
            let enabled = matches!(state_val, 2 | 4);
            let name = format!("{} · {}", pkg, task);
            out.push(StartupEntry {
                id: format!("uwp|{}|{}", pkg, task),
                source: "uwp".into(),
                source_label: "UWP · StartupTask".into(),
                hive: "HKCU".into(),
                key: base.to_string(),
                name,
                command: String::new(),
                state: if enabled { "enabled".into() } else { "disabled".into() },
                ..Default::default()
            });
        }
    }
    out
}

#[cfg(not(windows))]
fn registry_entries() -> Vec<StartupEntry> {
    Vec::new()
}
#[cfg(not(windows))]
fn folder_entries() -> Vec<StartupEntry> {
    Vec::new()
}
#[cfg(not(windows))]
fn task_entries() -> Vec<StartupEntry> {
    Vec::new()
}
#[cfg(not(windows))]
fn service_entries() -> Vec<StartupEntry> {
    Vec::new()
}
#[cfg(not(windows))]
fn uwp_entries() -> Vec<StartupEntry> {
    Vec::new()
}

/// Collect all startup entries with analysis. `store` enables the signature
/// and hash cache. `processes` is a current process snapshot for linking.
pub fn collect_startup(store: Option<&Store>, processes: &[ProcessInfo]) -> Vec<StartupEntry> {
    let mut entries: Vec<StartupEntry> = Vec::new();
    entries.extend(registry_entries());
    entries.extend(folder_entries());
    entries.extend(task_entries());
    entries.extend(service_entries());
    entries.extend(uwp_entries());

    // Index running processes by exe path and exe name.
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, p) in processes.iter().enumerate() {
        if let Some(exe) = &p.exe {
            by_path
                .entry(exe.replace('/', "\\").to_lowercase())
                .or_default()
                .push(i);
        }
        by_name
            .entry(p.name.to_lowercase())
            .or_default()
            .push(i);
    }

    let mut sig_memo: HashMap<String, (Option<String>, rustram_core::SignatureInfo)> = HashMap::new();

    for e in entries.iter_mut() {
        // Quiet flags.
        let (flags, quiet_reason) = if e.source == "service" || e.source == "uwp" {
            (Vec::new(), None)
        } else {
            detect_quiet_flags(&e.args)
        };
        e.quiet_flags = flags;
        e.quiet_reason = quiet_reason;

        // Risk / cost / role.
        let (risk, reason, role, can_disable, delay_supported) = classify(
            &e.name,
            e.exe_name.as_deref().unwrap_or(""),
            e.exe_path.as_deref().unwrap_or(""),
            &e.command,
            &e.source,
        );
        e.risk = risk;
        e.risk_reason = reason;
        e.role = role;
        e.can_disable = can_disable && !e.is_disabled();
        e.delay_supported = delay_supported && !e.is_disabled();

        // Path existence + signature + hash (cached).
        let path = e.exe_path.clone();
        if let Some(p) = path.as_deref() {
            let pp = Path::new(p);
            e.path_exists = pp.is_file();
            // Services are numerous; skip their signatures to keep the first
            // scan fast (cached file signatures are still used for the rest).
            if e.path_exists && e.source != "service" {
                let (sha, sig) = crate::signature::inspect_file_cached(pp, store, &mut sig_memo);
                e.sha256 = sha;
                e.signed = sig.signed;
                e.signature_valid = sig.valid;
                e.publisher = sig.publisher;
            }
        } else if e.source == "startup_folder" {
            e.path_exists = Path::new(&e.command).is_file();
        } else {
            e.path_exists = false;
        }

        // Link to running processes.
        let mut matched: Vec<usize> = Vec::new();
        if !e.running_pids.is_empty() {
            // Services already know their PID.
            for pid in &e.running_pids {
                if let Some(i) = processes.iter().position(|p| p.pid == *pid) {
                    matched.push(i);
                }
            }
        }
        if matched.is_empty() {
            if let Some(path) = &e.exe_path {
                if let Some(list) = by_path.get(&path.replace('/', "\\").to_lowercase()) {
                    matched.extend(list.iter().copied());
                }
            }
            if matched.is_empty() {
                if let Some(name) = &e.exe_name {
                    let low = name.to_lowercase();
                    let mut candidates = vec![low.clone()];
                    if let Some(stem) = low.strip_suffix(".lnk") {
                        candidates.push(format!("{}.exe", stem));
                        candidates.push(stem.to_string());
                    }
                    for c in candidates {
                        if let Some(list) = by_name.get(&c) {
                            matched.extend(list.iter().copied());
                        }
                    }
                }
            }
        }
        matched.sort();
        matched.dedup();
        e.running = !matched.is_empty();
        if e.source != "service" {
            e.running_pids = matched.iter().map(|i| processes[*i].pid).collect();
        }

        // Group memory: the matched process plus same-app processes (children).
        if !matched.is_empty() {
            let mut apps: HashSet<String> = HashSet::new();
            let mut pids: HashSet<u32> = HashSet::new();
            for i in &matched {
                apps.insert(processes[*i].app.to_lowercase());
                pids.insert(processes[*i].pid);
            }
            for p in processes.iter() {
                if pids.contains(&p.pid) || apps.contains(&p.app.to_lowercase()) {
                    e.group_private_bytes = e.group_private_bytes.saturating_add(p.private_bytes);
                    e.group_working_set = e.group_working_set.saturating_add(p.working_set);
                    e.group_cpu += p.cpu_percent;
                    if !e.running_pids.contains(&p.pid) {
                        e.running_pids.push(p.pid);
                    }
                }
            }
        }
    }

    // Duplicate detector: same executable (path or name) in several places.
    // Generic host binaries and system tasks are skipped to avoid noise.
    const GENERIC_HOSTS: &[&str] = &[
        "rundll32.exe", "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
        "wscript.exe", "cscript.exe", "mshta.exe", "conhost.exe", "dllhost.exe",
        "explorer.exe", "regsvr32.exe",
    ];
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        if e.source == "service" || e.role == "system" {
            continue;
        }
        let exe_low = e
            .exe_name
            .as_deref()
            .map(|n| n.to_lowercase())
            .unwrap_or_default();
        if GENERIC_HOSTS.contains(&exe_low.as_str()) {
            continue;
        }
        let key = e
            .exe_path
            .as_deref()
            .map(|p| p.replace('/', "\\").to_lowercase())
            .or_else(|| e.exe_name.as_deref().map(|n| n.to_lowercase()))
            .unwrap_or_default();
        if key.is_empty() {
            continue;
        }
        groups.entry(key).or_default().push(i);
    }
    for (_, idxs) in groups.into_iter() {
        if idxs.len() < 2 {
            continue;
        }
        let dup_name = entries[idxs[0]]
            .exe_name
            .clone()
            .unwrap_or_else(|| entries[idxs[0]].name.clone());
        let label = format!("дубль: {} в автозапуске {} раз(а)", dup_name, idxs.len());
        for i in idxs {
            entries[i].duplicate_group = Some(label.clone());
            if entries[i].risk != "protected" && !entries[i].risk_reason.contains("дубль") {
                entries[i]
                    .risk_reason
                    .push_str(" Дубль: та же программа уже есть в другом месте автозапуска.");
            }
            if entries[i].risk == "caution" && entries[i].role == "unknown" {
                entries[i].risk = "suspicious".into();
            }
        }
    }

    // Stable ordering: actionable enabled user entries first, then tasks, services, disabled.
    entries.sort_by(|a, b| {
        let rank = |e: &StartupEntry| -> u8 {
            if e.source == "service" || e.source == "uwp" {
                3
            } else if e.is_disabled() {
                4
            } else if e.running {
                0
            } else if !e.quiet_flags.is_empty() {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries
}

/// Which profile entries should be disabled ("games", "work", "min-ram").
pub fn profile_matches(profile: &str, e: &StartupEntry) -> bool {
    if !e.can_disable || e.is_disabled() {
        return false;
    }
    if e.source == "service" || e.source == "uwp" || e.risk == "protected" {
        return false;
    }
    let n = e.name.to_lowercase();
    let is_lively = n.contains("lively");
    let is_rainmeter = n.contains("rainmeter");
    let is_messenger = e.role == "messenger";
    let is_game = e.role == "game";
    let is_browser_auto = n.contains("chromeautolaunch") || n.contains("edgeautolaunch");
    match profile {
        "games" => is_messenger || is_lively || is_rainmeter || is_browser_auto,
        "work" => is_game || is_lively || is_rainmeter,
        "min-ram" => {
            e.risk == "safe" || is_messenger || is_game || is_lively || is_rainmeter || e.role == "utility"
        }
        _ => false,
    }
}

/// Rule-based audit ("zoo") of startup entries. Always available, no AI needed.
pub fn audit_startup(entries: &[StartupEntry]) -> Vec<serde_json::Value> {
    let mut findings: Vec<serde_json::Value> = Vec::new();
    // 1. Duplicates.
    let mut dup: HashMap<String, Vec<&StartupEntry>> = HashMap::new();
    for e in entries {
        if let Some(g) = &e.duplicate_group {
            dup.entry(g.clone())
                .or_default()
                .push(e);
        }
    }
    for (label, list) in dup {
        let names: Vec<String> = list.iter().map(|e| e.name.clone()).collect();
        findings.push(serde_json::json!({
            "kind": "duplicate",
            "severity": "warn",
            "title": label,
            "detail": format!("Одинаковая программа запускается из нескольких мест: {}. Лишние записи можно отключить.", names.join(", ")),
            "entry_ids": list.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
        }));
    }
    // 2. Broken paths.
    let is_abs = |p: &str| {
        (p.len() >= 3 && p.as_bytes()[1] == b':')
            || p.starts_with("\\\\")
    };
    let broken: Vec<&StartupEntry> = entries
        .iter()
        .filter(|e| {
            e.source != "uwp"
                && e.source != "service"
                && e.source != "startup_folder"
                && e.exe_path.as_deref().map(is_abs).unwrap_or(false)
                && !e.path_exists
                && !e.is_disabled()
        })
        .collect();
    for e in broken {
        findings.push(serde_json::json!({
            "kind": "broken_path",
            "severity": "warn",
            "title": format!("Битый путь: {}", e.name),
            "detail": format!("Файл не найден: {}. Запись можно удалить или отключить.", e.exe_path.clone().unwrap_or_default()),
            "entry_ids": vec![e.id.clone()],
        }));
    }
    // 3. Quiet background launchers currently running.
    for e in entries.iter().filter(|e| !e.quiet_flags.is_empty() && e.running && !e.is_disabled()) {
        findings.push(serde_json::json!({
            "kind": "quiet_running",
            "severity": "info",
            "title": format!("Тихий запуск в фоне: {}", e.name),
            "detail": format!("{} Сейчас работает, занимает {} ({} проц.).", e.quiet_reason.clone().unwrap_or_default(), rustram_core::fmt_bytes(e.group_private_bytes), e.running_pids.len()),
            "entry_ids": vec![e.id.clone()],
        }));
    }
    // 4. Updaters.
    for e in entries.iter().filter(|e| e.role == "updater" && !e.is_disabled() && e.source != "service") {
        findings.push(serde_json::json!({
            "kind": "updater",
            "severity": "info",
            "title": format!("Апдейтер: {}", e.name),
            "detail": "Запускается при входе для проверки обновлений. Если обновления не нужны — можно отключить и обновлять вручную.",
            "entry_ids": vec![e.id.clone()],
        }));
    }
    // 5. Unsigned / invalid signature entries (non-system, files exist).
    for e in entries.iter().filter(|e| {
        !e.is_disabled()
            && e.path_exists
            && e.signature_valid == false
            && e.source != "service"
            && e.source != "uwp"
            && e.role != "system"
    }) {
        findings.push(serde_json::json!({
            "kind": "unsigned",
            "severity": "warn",
            "title": format!("Без валидной подписи: {}", e.name),
            "detail": format!("Файл {} не имеет валидной цифровой подписи. Проверьте его источник.", e.exe_path.clone().unwrap_or_default()),
            "entry_ids": vec![e.id.clone()],
        }));
    }
    findings
}
