//! Elevated helper crate. Contains the fixed protocol, protected IPC and launcher.

pub mod exec;
pub mod ipc;
pub mod pipe_server;
pub mod protocol;

pub use exec::execute;
pub use protocol::{cleanup_tool_command, HelperRequest, HelperResponse};

/// Is the current process running with administrator rights?
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Path to the helper binary next to the current executable.
pub fn helper_exe_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for name in ["rustram-helper.exe", "rustram-helper"] {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Run a request: in-process if allowed, otherwise through the elevated helper.
pub fn invoke(request: &HelperRequest) -> HelperResponse {
    if request.requires_admin() && !is_elevated() {
        return ipc::invoke_elevated(request);
    }
    execute(request)
}

#[cfg(windows)]
pub fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}
