//! File signature check (WinVerifyTrust), publisher from file version info,
//! SHA-256 hashing with caching.

use rustram_core::storage::FileCacheRow;
use rustram_core::{SignatureInfo, Store as CoreStore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Compute SHA-256 of a file.
pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

/// SHA-256 of the first `len` bytes (for duplicate detection).
pub fn sha256_prefix(path: &Path, len: u64) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut remaining = len;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Check Authenticode signature with WinVerifyTrust.
pub fn check_signature(path: &Path) -> SignatureInfo {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::core::GUID;
        use windows::Win32::Foundation::{HANDLE, HWND};
        use windows::Win32::Security::WinTrust::{
            WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
            WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
            WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        };

        let wide = to_wide(&path.to_string_lossy());
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: windows::core::PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: windows::core::PWSTR::null(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: Default::default(),
            pSignatureSettings: std::ptr::null_mut(),
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
        };
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                HWND(std::ptr::null_mut()),
                &mut action,
                &mut data as *mut WINTRUST_DATA as *mut c_void,
            )
        };
        // Close state.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                HWND(std::ptr::null_mut()),
                &mut action,
                &mut data as *mut WINTRUST_DATA as *mut c_void,
            );
        }
        let valid = status == 0;
        if valid {
            let signer = file_publisher(path);
            return SignatureInfo {
                signed: true,
                valid: true,
                publisher: signer.clone(),
                signer,
            };
        }
        // Distinguish "no signature" from "invalid signature".
        let no_sig = status == (0x800B0100u32 as i32); // TRUST_E_NOSIGNATURE
        return SignatureInfo {
            signed: !no_sig,
            valid: false,
            signer: None,
            publisher: None,
        };
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        SignatureInfo::default()
    }
}

/// Publisher string from the file's version resource (CompanyName).
/// Used only when the signature is valid.
pub fn file_publisher(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        };

        let wide = to_wide(&path.to_string_lossy());
        let mut handle: u32 = 0;
        let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&mut handle)) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, buf.as_mut_ptr() as *mut c_void) }
            .ok()?;

        // Read translation table to pick language/codepage.
        let tr_wide = to_wide("\\VarFileInfo\\Translation");
        let mut tr_ptr: *mut c_void = std::ptr::null_mut();
        let mut tr_len: u32 = 0;
        let tr_ok = unsafe {
            VerQueryValueW(
                buf.as_ptr() as *const c_void,
                PCWSTR(tr_wide.as_ptr()),
                &mut tr_ptr,
                &mut tr_len,
            )
            .as_bool()
        };
        let mut translations: Vec<(u16, u16)> = Vec::new();
        if tr_ok && !tr_ptr.is_null() && tr_len >= 4 {
            let count = (tr_len / 4) as usize;
            let words = unsafe { std::slice::from_raw_parts(tr_ptr as *const u16, count * 2) };
            for i in 0..count.min(8) {
                translations.push((words[i * 2], words[i * 2 + 1]));
            }
        }
        if translations.is_empty() {
            translations.push((0x0409, 0x04B0));
            translations.push((0x0409, 0x04E4));
        }

        for (lang, cp) in translations {
            let key = format!("\\StringFileInfo\\{:04x}{:04x}\\CompanyName", lang, cp);
            let key_wide = to_wide(&key);
            let mut val_ptr: *mut c_void = std::ptr::null_mut();
            let mut val_len: u32 = 0;
            let ok = unsafe {
                VerQueryValueW(
                    buf.as_ptr() as *const c_void,
                    PCWSTR(key_wide.as_ptr()),
                    &mut val_ptr,
                    &mut val_len,
                )
                .as_bool()
            };
            if ok && !val_ptr.is_null() && val_len > 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize)
                };
                let s = String::from_utf16_lossy(slice);
                let s = s.trim_matches('\0').trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Returns (sha256, signature) for a file, using the SQLite file cache.
pub fn inspect_file_cached(
    path: &Path,
    store: Option<&CoreStore>,
    memo: &mut HashMap<String, (Option<String>, SignatureInfo)>,
) -> (Option<String>, SignatureInfo) {
    let key = path.to_string_lossy().to_lowercase();
    if let Some(hit) = memo.get(&key) {
        return hit.clone();
    }
    let meta = std::fs::metadata(path).ok();
    let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Some(st) = store {
        if let Ok(Some(row)) = st.get_file_cache(&key, size, mtime) {
            let sig = SignatureInfo {
                signed: row.signed,
                valid: row.valid,
                signer: row.signer.clone(),
                publisher: row.publisher.clone(),
            };
            let out = (row.sha256, sig);
            memo.insert(key, out.clone());
            return out;
        }
    }

    let sha = sha256_file(path).ok();
    let sig = check_signature(path);
    if let (Some(st), Ok(_)) = (store, std::fs::metadata(path)) {
        let row = FileCacheRow {
            path: key.clone(),
            size,
            mtime,
            sha256: sha.clone(),
            signed: sig.signed,
            valid: sig.valid,
            signer: sig.signer.clone(),
            publisher: sig.publisher.clone(),
        };
        let _ = st.put_file_cache(&row);
    }
    let out = (sha, sig);
    memo.insert(key, out.clone());
    out
}
