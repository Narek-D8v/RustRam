//! Server side used by the elevated helper binary.
//!
//! Creates a named pipe whose DACL grants access only to the current user SID
//! and serves exactly one request before exiting.

use crate::{execute, HelperResponse};

#[cfg(windows)]
pub fn serve(pipe_name: &str) -> HelperResponse {
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Security::{
        AddAccessAllowedAce, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
        SetSecurityDescriptorDacl, ACL, ACE_REVISION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, TOKEN_USER, TOKEN_QUERY, TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, NAMED_PIPE_MODE, PIPE_READMODE_MESSAGE,
        PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn err(msg: impl Into<String>) -> HelperResponse {
        HelperResponse::err(msg)
    }

    let name_wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    // Resolve the current user SID.
    let mut token = HANDLE::default();
    if let Err(e) = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } {
        return err(format!("OpenProcessToken: {}", e));
    }
    let mut tu_buf = [0u8; 256];
    let mut needed = 0u32;
    let token_result = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(tu_buf.as_mut_ptr() as *mut c_void),
            tu_buf.len() as u32,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    if let Err(e) = token_result {
        return err(format!("GetTokenInformation(TokenUser): {}", e));
    }
    let user_sid = unsafe { (*(tu_buf.as_ptr() as *const TOKEN_USER)).User.Sid };

    // DACL: only the current user may connect.
    let mut acl_buf = vec![0u8; 256];
    let acl = acl_buf.as_mut_ptr() as *mut ACL;
    let revision = ACE_REVISION(2);
    if let Err(e) = unsafe { InitializeAcl(acl, acl_buf.len() as u32, revision) } {
        return err(format!("InitializeAcl: {}", e));
    }
    if let Err(e) = unsafe {
        AddAccessAllowedAce(acl, revision, GENERIC_READ.0 | GENERIC_WRITE.0, user_sid)
    } {
        return err(format!("AddAccessAllowedAce: {}", e));
    }
    let mut sd = SECURITY_DESCRIPTOR::default();
    let psd = PSECURITY_DESCRIPTOR(&mut sd as *mut _ as *mut c_void);
    if let Err(e) = unsafe { InitializeSecurityDescriptor(psd, 1) } {
        return err(format!("InitializeSecurityDescriptor: {}", e));
    }
    if let Err(e) = unsafe { SetSecurityDescriptorDacl(psd, true, Some(acl), false) } {
        return err(format!("SetSecurityDescriptorDacl: {}", e));
    }
    let sec_attr = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd.0,
        bInheritHandle: false.into(),
    };

    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name_wide.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            NAMED_PIPE_MODE(PIPE_TYPE_MESSAGE.0 | PIPE_READMODE_MESSAGE.0 | PIPE_WAIT.0),
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            Some(&sec_attr),
        )
    };
    if handle.is_invalid() {
        return err("не удалось создать helper pipe");
    }
    if let Err(e) = unsafe { ConnectNamedPipe(handle, None) } {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return err(format!("helper не дождался подключения: {}", e));
    }

    let mut buf = vec![0u8; 64 * 1024];
    let mut read = 0u32;
    let read_result = unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read), None) };
    let response = if read_result.is_err() || read == 0 {
        HelperResponse::err("не удалось прочитать запрос из pipe")
    } else {
        match serde_json::from_slice::<crate::HelperRequest>(&buf[..read as usize]) {
            Ok(req) => execute(&req),
            Err(e) => HelperResponse::err(format!("некорректный запрос: {}", e)),
        }
    };
    let json = serde_json::to_vec(&response)
        .unwrap_or_else(|_| b"{\"ok\":false,\"message\":\"serialize error\"}".to_vec());
    let _ = unsafe { WriteFile(handle, Some(&json), None, None) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    response
}

#[cfg(not(windows))]
pub fn serve(_pipe_name: &str) -> HelperResponse {
    HelperResponse::err("named pipe поддерживается только в Windows")
}
