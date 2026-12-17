//! Hard-coded protection lists. The AI layer cannot change them.

use std::path::Path;

/// Process names that must never be killed, suspended or throttled.
pub const CRITICAL_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "memory compression",
    "registry",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "svchost.exe",
];

pub fn is_critical_process(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    CRITICAL_NAMES.iter().any(|c| *c == lower)
}

/// Paths that RustRam never deletes and never offers for cleanup.
const FORBIDDEN_DIRS: &[&str] = &[
    "system32",
    "syswow64",
    "winsxs",
    "system volume information",
    "$recycle.bin",
    "boot",
    "recovery",
    "windows\\system32",
];

const FORBIDDEN_FILES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "bootmgr",
    "ntldr",
    "ntuser.dat",
    "usrclass.dat",
];
// Registry hive names are only protected inside %SystemRoot%\System32,
// which is already covered by the System32 check below. Keeping generic
// names like "system"/"default" in FORBIDDEN_FILES would block unrelated
// user files and directories with the same name.

fn system_root() -> String {
    std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .replace('/', "\\")
        .to_lowercase()
}

fn normalize(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\").to_lowercase();
    // strip trailing backslash (except drive root)
    if s.len() > 3 {
        s.trim_end_matches('\\').to_string()
    } else {
        s
    }
}

/// True if the path is in a protected system location.
pub fn is_forbidden_path(path: &Path) -> bool {
    let p = normalize(path);
    let root = system_root();
    let win_dir = format!("{}\\", root);

    // registry hives and anything directly in System32 / SysWOW64 / WinSxS
    if let Some(file) = Path::new(&p).file_name().and_then(|f| f.to_str()) {
        if FORBIDDEN_FILES.contains(&file) {
            return true;
        }
    }
    // Check every path component after the Windows directory.
    if let Some(rest) = p.strip_prefix(&win_dir) {
        let first = rest.split('\\').next().unwrap_or("");
        if first == "system32" || first == "syswow64" || first == "winsxs" {
            return true;
        }
    }
    for dir in FORBIDDEN_DIRS {
        if p.ends_with(&format!("\\{}", dir)) || p.contains(&format!("\\{}\\", dir)) {
            return true;
        }
    }
    p.contains("\\registry")
}

/// Ensure a delete target is not protected. Returns a human-readable error.
pub fn check_deletable(path: &Path) -> Result<(), String> {
    if is_forbidden_path(path) {
        return Err(format!(
            "запрещённый путь, RustRam его не трогает: {}",
            path.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "ссылка или junction не удаляется: {}",
                path.display()
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(format!(
                    "точка повторной обработки (junction) не удаляется: {}",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}
