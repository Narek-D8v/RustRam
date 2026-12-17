//! Rule-based suspicious process scoring. No AI here.

use crate::model::ProcessInfo;
use serde::{Deserialize, Serialize};

pub const POINTS_UNSIGNED: i32 = 25;
pub const POINTS_BAD_LOCATION: i32 = 20;
pub const POINTS_SYSTEM_NAME_WRONG_PATH: i32 = 40;
pub const POINTS_STRANGE_PARENT: i32 = 30;
pub const POINTS_ENCODED_CMD: i32 = 30;
pub const POINTS_UNKNOWN_AUTOSTART: i32 = 15;
pub const POINTS_IDLE_LOAD: i32 = 20;
pub const POINTS_KNOWN_SIGNED: i32 = -30;

pub const THRESHOLD_CHECK: i32 = 30;
pub const THRESHOLD_DETAILED: i32 = 60;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Check,
    Detailed,
}

impl RiskLevel {
    pub fn label(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "спокойно",
            RiskLevel::Check => "проверить",
            RiskLevel::Detailed => "детальный разбор",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RiskReason {
    pub factor: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RiskAssessment {
    pub score: i32,
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
}

impl RiskAssessment {
    pub fn level_for(score: i32) -> RiskLevel {
        if score >= THRESHOLD_DETAILED {
            RiskLevel::Detailed
        } else if score >= THRESHOLD_CHECK {
            RiskLevel::Check
        } else {
            RiskLevel::Safe
        }
    }

    pub fn reason_summary(&self) -> Vec<String> {
        self.reasons
            .iter()
            .map(|r| format!("{} ({:+}): {}", r.factor, r.points, r.detail))
            .collect()
    }
}

/// System file names that must live in System32/SysWOW64/Windows only.
const SYSTEM_FILE_NAMES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "winlogon.exe",
    "smss.exe",
    "services.exe",
    "wininit.exe",
    "spoolsv.exe",
    "dwm.exe",
    "taskhostw.exe",
    "conhost.exe",
    "explorer.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "winver.exe",
    "notepad.exe",
];

/// Document/browser apps that must not spawn script interpreters.
const STRANGE_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "teams.exe",
    "acrord32.exe",
    "acrobat.exe",
    "wmplayer.exe",
    "mspub.exe",
    "onenote.exe",
    "thunderbird.exe",
];

const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "hh.exe",
    "forfiles.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "installutil.exe",
];

const SUSPICIOUS_LOCATIONS: &[&str] = &[
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\appdata\\",
];

pub fn assess_process(
    p: &ProcessInfo,
    known_publishers: &[String],
    idle_seconds: u64,
) -> RiskAssessment {
    let mut reasons: Vec<RiskReason> = Vec::new();
    let name_lower = p.name.to_lowercase();
    let exe_lower = p.exe.as_deref().unwrap_or("").replace('/', "\\").to_lowercase();

    // 1. No signature or invalid signature.
    if !p.signature.signed || !p.signature.valid {
        reasons.push(RiskReason {
            factor: "нет подписи или она недействительна".into(),
            points: POINTS_UNSIGNED,
            detail: if p.signature.signed {
                "цифровая подпись есть, но не проверена".into()
            } else {
                "цифровая подпись отсутствует".into()
            },
        });
    }

    // 2. Runs from Temp / AppData / Downloads.
    if !exe_lower.is_empty() && SUSPICIOUS_LOCATIONS.iter().any(|loc| exe_lower.contains(loc)) {
        reasons.push(RiskReason {
            factor: "запуск из Temp/AppData/Downloads".into(),
            points: POINTS_BAD_LOCATION,
            detail: exe_lower.clone(),
        });
    }

    // 3. System file name from a foreign path.
    if SYSTEM_FILE_NAMES.contains(&name_lower.as_str()) && !exe_lower.is_empty() {
        let sysroot = std::env::var("SystemRoot")
            .unwrap_or_else(|_| "C:\\Windows".into())
            .replace('/', "\\")
            .to_lowercase();
        let in_system = exe_lower.starts_with(&format!("{}\\system32\\", sysroot))
            || exe_lower.starts_with(&format!("{}\\syswow64\\", sysroot))
            || exe_lower == format!("{}\\explorer.exe", sysroot);
        if !in_system {
            reasons.push(RiskReason {
                factor: "имя системного файла, но чужой путь".into(),
                points: POINTS_SYSTEM_NAME_WRONG_PATH,
                detail: exe_lower.clone(),
            });
        }
    }

    // 4. Strange parent.
    if let Some(parent) = p.parent_name.as_deref() {
        let pl = parent.to_lowercase();
        if SCRIPT_HOSTS.contains(&name_lower.as_str()) && STRANGE_PARENTS.contains(&pl.as_str()) {
            reasons.push(RiskReason {
                factor: "странный родитель".into(),
                points: POINTS_STRANGE_PARENT,
                detail: format!("{} запустил {}", parent, p.name),
            });
        }
    }

    // 5. Encoded command in arguments.
    let cmd_lower = p.cmdline.to_lowercase();
    let encoded_tokens = [
        "-encodedcommand",
        "-enc ",
        " -enc",
        "frombase64string",
        "certutil -decode",
        "certutil.exe -decode",
        "/encode",
        "bitsadmin /transfer",
        "downloadstring",
        "invoke-expression",
        "iex(",
        " -w hidden",
        " -windowstyle hidden",
    ];
    let has_encoded = encoded_tokens.iter().any(|t| cmd_lower.contains(t))
        || cmd_lower
            .split_whitespace()
            .any(|w| w.len() >= 40 && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='));
    if has_encoded && SCRIPT_HOSTS.contains(&name_lower.as_str()) {
        reasons.push(RiskReason {
            factor: "закодированная команда в аргументах".into(),
            points: POINTS_ENCODED_CMD,
            detail: "в командной строке есть признаки кодирования или скрытого запуска".into(),
        });
    }

    // 6. Autostart without a clear publisher.
    let publisher_known = p
        .signature
        .publisher
        .as_deref()
        .map(|pubr| publisher_is_known(pubr, known_publishers))
        .unwrap_or(false);
    if p.autostart && (!p.signature.valid || !publisher_known) {
        reasons.push(RiskReason {
            factor: "автозагрузка без понятного издателя".into(),
            points: POINTS_UNKNOWN_AUTOSTART,
            detail: p.autostart_names.join(", "),
        });
    }

    // 7. Long CPU load while the user is idle.
    if idle_seconds >= 60 && p.cpu_percent >= 40.0 && p.category != crate::Category::SystemCritical {
        reasons.push(RiskReason {
            factor: "нагрузка на CPU при простое".into(),
            points: POINTS_IDLE_LOAD,
            detail: format!("{:.0}% CPU, пользователь не активен {} с", p.cpu_percent, idle_seconds),
        });
    }

    // 8. Valid signature of a known publisher.
    if p.signature.signed && p.signature.valid && publisher_known {
        reasons.push(RiskReason {
            factor: "действительная подпись известного издателя".into(),
            points: POINTS_KNOWN_SIGNED,
            detail: p.signature.publisher.clone().unwrap_or_default(),
        });
    }

    let score = reasons.iter().map(|r| r.points).sum::<i32>().max(0);
    RiskAssessment {
        score,
        level: RiskAssessment::level_for(score),
        reasons,
    }
}

pub fn publisher_is_known(publisher: &str, known: &[String]) -> bool {
    let lower = publisher.to_lowercase();
    known.iter().any(|k| {
        let k = k.to_lowercase();
        !k.is_empty() && (lower.contains(&k) || k.contains(&lower))
    })
}
