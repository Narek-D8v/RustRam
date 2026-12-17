//! Client side of protected local IPC for the elevated helper.
//!
//! The pipe name is unguessable and passed directly on the helper command
//! line. Requests never touch a predictable temp file. The elevated helper
//! creates the pipe with a DACL limited to the current user SID.

use crate::{HelperRequest, HelperResponse};

/// 128-bit unguessable token derived from an OS-random hasher seed.
#[cfg(windows)]
fn pipe_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let state = RandomState::new();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut out = String::with_capacity(32);
    for i in 0..2u8 {
        let mut h = state.build_hasher();
        (std::process::id(), ts, i, "rustram-helper-pipe").hash(&mut h);
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

#[cfg(windows)]
pub fn invoke_elevated(request: &HelperRequest) -> HelperResponse {
    use std::os::windows::process::CommandExt;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, OPEN_EXISTING,
    };

    fn err(msg: impl Into<String>) -> HelperResponse {
        HelperResponse::err(msg)
    }

    let helper = match super::helper_exe_path() {
        Some(p) => p,
        None => {
            return err(
                "rustram-helper.exe не найден рядом с rustram.exe. Соберите workspace: cargo build --workspace",
            )
        }
    };

    let name = format!(r"\\.\pipe\rustram-{}", pipe_nonce());
    let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

    // Launch the elevated helper. No -Wait: it listens for our connection,
    // so waiting for it to exit here would deadlock.
    let ps = format!(
        "Start-Process -FilePath '{}' -ArgumentList @('--pipe','{}') -Verb RunAs -WindowStyle Hidden",
        super::ps_quote(&helper.to_string_lossy()),
        super::ps_quote(&name),
    );
    let launch = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps,
        ])
        .creation_flags(0x0800_0000u32)
        .status();
    if let Err(e) = launch {
        return err(format!("не удалось запустить PowerShell: {}", e));
    }

    // Wait up to two minutes for the helper to create the pipe (covers the
    // UAC prompt). If the user declines, we return an error instead of
    // hanging forever.
    let mut handle: Option<HANDLE> = None;
    for _ in 0..1200 {
        let h = unsafe {
            CreateFileW(
                PCWSTR(name_wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )
        };
        if let Ok(h) = h {
            handle = Some(h);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let handle = match handle {
        Some(h) => h,
        None => {
            return err(
                "helper не запустился за 2 минуты; запрос прав администратора мог быть отклонён",
            )
        }
    };

    let json = match serde_json::to_vec(request) {
        Ok(j) => j,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return err(format!("сериализация запроса: {}", e));
        }
    };
    let mut written = 0u32;
    if unsafe { WriteFile(handle, Some(&json), Some(&mut written), None) }.is_err() {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return err("не удалось записать запрос в helper pipe");
    }
    let mut buf = [0u8; 64 * 1024];
    let mut read = 0u32;
    let read_result = unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read), None) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if read_result.is_err() || read == 0 {
        return err("helper не вернул ответ");
    }
    serde_json::from_slice::<HelperResponse>(&buf[..read as usize])
        .unwrap_or_else(|e| err(format!("неверный ответ helper: {}", e)))
}

#[cfg(not(windows))]
pub fn invoke_elevated(_request: &HelperRequest) -> HelperResponse {
    HelperResponse::err("повышение прав поддерживается только в Windows")
}
