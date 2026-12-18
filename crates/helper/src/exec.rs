//! Execution of helper requests (runs elevated when needed).

use crate::protocol::{cleanup_tool_command, HelperRequest, HelperResponse};

pub fn execute(req: &HelperRequest) -> HelperResponse {
    match req {
        HelperRequest::QueryServiceStartup { name } => query_service_startup(name),
        HelperRequest::StopService { name } => stop_service(name),
        HelperRequest::StartService { name } => start_service(name),
        HelperRequest::DisableService { name } => set_service_startup(name, 4, "служба отключена"),
        HelperRequest::EnableService { name } => set_service_startup(name, 3, "служба включена (вручную)"),
        HelperRequest::RestoreServiceStartup { name, start_type } => {
            set_service_startup(name, *start_type, "тип запуска службы восстановлен")
        }
        HelperRequest::DisableAutostart { hive, key, value_name } => {
            remove_autostart(hive, key, value_name)
        }
        HelperRequest::RestoreAutostart { hive, key, value_name, command } => {
            restore_autostart(hive, key, value_name, command)
        }
        HelperRequest::KillProcess { pid, expected_start_time, expected_exe } => {
            kill_process(*pid, *expected_start_time, expected_exe)
        }
        HelperRequest::SuspendProcess { pid, expected_start_time, expected_exe } => {
            suspend_resume(*pid, *expected_start_time, expected_exe, true)
        }
        HelperRequest::ResumeProcess { pid, expected_start_time, expected_exe } => {
            suspend_resume(*pid, *expected_start_time, expected_exe, false)
        }
        HelperRequest::EmptyWorkingSet { pid, expected_start_time, expected_exe } => {
            empty_working_set(*pid, *expected_start_time, expected_exe)
        }
        HelperRequest::SetEcoQos { pid, expected_start_time, expected_exe } => {
            set_eco_qos(*pid, *expected_start_time, expected_exe)
        }
        HelperRequest::RunCleanupTool { tool } => run_cleanup_tool(tool),
    }
}

fn run_cleanup_tool(tool: &str) -> HelperResponse {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let (exe, args) = match cleanup_tool_command(tool) {
        Some(v) => v,
        None => return HelperResponse::err(format!("инструмент '{}' не входит в список разрешённых", tool)),
    };
    match std::process::Command::new(exe)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
    {
        Ok(status) => {
            if status.success() {
                HelperResponse::ok(format!("{} {:?} завершён успешно", exe, args))
            } else {
                HelperResponse::err(format!("{} {:?} завершился с кодом {:?}", exe, args, status.code()))
            }
        }
        Err(e) => HelperResponse::err(format!("не удалось запустить {}: {}", exe, e)),
    }
}

// ------------------------- autostart (winreg) -------------------------

fn autostart_key(hive: &str, key: &str) -> Result<winreg::RegKey, String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
    use winreg::RegKey;

    // Only the Run keys RustRam itself scans may be touched. Without this
    // allowlist the elevated protocol could write arbitrary registry values.
    const ALLOWED_KEYS: &[&str] = &[
        "software\\microsoft\\windows\\currentversion\\run",
        "software\\microsoft\\windows\\currentversion\\runonce",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\run",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\runonce",
        "software\\microsoft\\windows\\currentversion\\runservices",
        "software\\microsoft\\windows\\currentversion\\runservicesonce",
        "software\\microsoft\\windows\\currentversion\\policies\\explorer\\run",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\policies\\explorer\\run",
    ];
    let normalized = key.replace('/', "\\").to_lowercase();
    if !ALLOWED_KEYS.contains(&normalized.as_str()) {
        return Err(format!("ключ автозагрузки '{}' не разрешён", key));
    }

    let root = if hive.eq_ignore_ascii_case("HKLM") || hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else if hive.eq_ignore_ascii_case("HKCU") || hive.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
        RegKey::predef(HKEY_CURRENT_USER)
    } else {
        return Err(format!("неизвестная ветвь реестра: {}", hive));
    };
    root.open_subkey_with_flags(key, KEY_ALL_ACCESS)
        .map_err(|e| format!("не удалось открыть ключ {}: {}", key, e))
}

fn remove_autostart(hive: &str, key: &str, value_name: &str) -> HelperResponse {
    let k = match autostart_key(hive, key) {
        Ok(k) => k,
        Err(e) => return HelperResponse::err(e),
    };
    match k.delete_value(value_name) {
        Ok(()) => HelperResponse::ok(format!("автозагрузка '{}' отключена", value_name)),
        Err(e) => HelperResponse::err(format!("не удалось удалить значение '{}': {}", value_name, e)),
    }
}

fn restore_autostart(hive: &str, key: &str, value_name: &str, command: &str) -> HelperResponse {
    let k = match autostart_key(hive, key) {
        Ok(k) => k,
        Err(e) => return HelperResponse::err(e),
    };
    match k.set_value(value_name, &command) {
        Ok(()) => HelperResponse::ok(format!("автозагрузка '{}' восстановлена", value_name)),
        Err(e) => HelperResponse::err(format!("не удалось восстановить '{}': {}", value_name, e)),
    }
}

// ------------------------- process operations -------------------------

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn filetime_to_unix(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    let v = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    v.saturating_sub(EPOCH_DIFF) / 10_000_000
}

#[cfg(windows)]
fn norm_path(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}

/// Verify PID identity (start time + exe path) and that the process is not
/// protected. Returns an opened handle with the requested access.
#[cfg(windows)]
fn verify_and_open(
    pid: u32,
    expected_start_time: u64,
    expected_exe: &Option<String>,
    access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS,
) -> Result<windows::Win32::Foundation::HANDLE, String> {
    use std::path::Path;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({}): {}", pid, e))?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let exe = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()
    .map(|_| String::from_utf16_lossy(&buf[..len as usize]));
    let exe = match exe {
        Some(e) => e,
        None => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err("не удалось получить путь процесса".into());
        }
    };
    if let Some(fname) = Path::new(&exe).file_name().and_then(|n| n.to_str()) {
        if rustram_core::is_critical_process(fname) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "процесс '{}' критичный: RustRam не выполняет действия с ним",
                fname
            ));
        }
    }
    if let Some(expected) = expected_exe {
        if !expected.is_empty() && norm_path(expected) != norm_path(&exe) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err("PID уже принадлежит другому процессу (путь изменился)".into());
        }
    }
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
    }
    .is_ok();
    if !ok {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err("не удалось получить время запуска процесса".into());
    }
    let start = filetime_to_unix(creation);
    if expected_start_time != 0 && start.abs_diff(expected_start_time) > 2 {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err("PID уже принадлежит другому процессу (время запуска изменилось)".into());
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    unsafe { OpenProcess(access, false, pid) }
        .map_err(|e| format!("OpenProcess с нужными правами: {}", e))
}

#[cfg(windows)]
fn kill_process(pid: u32, expected_start_time: u64, expected_exe: &Option<String>) -> HelperResponse {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::TerminateProcess;
    use windows::Win32::System::Threading::PROCESS_TERMINATE;
    let handle = match verify_and_open(pid, expected_start_time, expected_exe, PROCESS_TERMINATE) {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let result = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    match result {
        Ok(()) => HelperResponse::ok(format!("процесс {} остановлен", pid)),
        Err(e) => HelperResponse::err(format!("TerminateProcess: {}", e)),
    }
}

#[cfg(windows)]
fn suspend_resume(
    pid: u32,
    expected_start_time: u64,
    expected_exe: &Option<String>,
    suspend: bool,
) -> HelperResponse {
    use windows::core::{s, PCSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Threading::PROCESS_SUSPEND_RESUME;
    let handle = match verify_and_open(pid, expected_start_time, expected_exe, PROCESS_SUSPEND_RESUME) {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let result = (|| -> Result<(), String> {
        let ntdll = unsafe { GetModuleHandleW(windows::core::w!("ntdll.dll")) }
            .map_err(|e| format!("ntdll: {}", e))?;
        let name = if suspend { s!("NtSuspendProcess") } else { s!("NtResumeProcess") };
        let proc = unsafe { GetProcAddress(ntdll, PCSTR(name.as_ptr())) }
            .ok_or_else(|| "функция ntdll не найдена".to_string())?;
        let func: unsafe extern "system" fn(HANDLE) -> i32 = unsafe { std::mem::transmute(proc) };
        let status = unsafe { func(handle) };
        if status < 0 {
            Err(format!("Nt{}Process вернул код {:#x}", if suspend { "Suspend" } else { "Resume" }, status))
        } else {
            Ok(())
        }
    })();
    unsafe {
        let _ = CloseHandle(handle);
    }
    match result {
        Ok(()) => HelperResponse::ok(format!(
            "процесс {} {}",
            pid,
            if suspend { "приостановлен" } else { "возобновлён" }
        )),
        Err(e) => HelperResponse::err(e),
    }
}

#[cfg(windows)]
fn empty_working_set(pid: u32, expected_start_time: u64, expected_exe: &Option<String>) -> HelperResponse {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_SET_QUOTA};
    let handle = match verify_and_open(
        pid,
        expected_start_time,
        expected_exe,
        PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA,
    ) {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let ok = unsafe { K32EmptyWorkingSet(handle) }.as_bool();
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok {
        HelperResponse::ok(format!(
            "рабочий набор процесса {} очищен (цифра упадёт временно, возможны подтормаживания)",
            pid
        ))
    } else {
        HelperResponse::err("K32EmptyWorkingSet не сработал (нет прав или процесс защищён)")
    }
}

#[cfg(windows)]
fn set_eco_qos(pid: u32, expected_start_time: u64, expected_exe: &Option<String>) -> HelperResponse {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        SetPriorityClass, IDLE_PRIORITY_CLASS, PROCESS_SET_INFORMATION,
    };
    let handle = match verify_and_open(
        pid,
        expected_start_time,
        expected_exe,
        PROCESS_SET_INFORMATION,
    ) {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let result = unsafe { SetPriorityClass(handle, IDLE_PRIORITY_CLASS) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    match result {
        Ok(()) => HelperResponse::ok(format!(
            "процессу {} назначен низкий приоритет (память не освобождается, меньше расход CPU и батареи)",
            pid
        )),
        Err(e) => HelperResponse::err(format!("SetPriorityClass: {}", e)),
    }
}

#[cfg(not(windows))]
fn kill_process(_pid: u32, _s: u64, _e: &Option<String>) -> HelperResponse {
    HelperResponse::err("действия с процессами поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn suspend_resume(_pid: u32, _s: u64, _e: &Option<String>, _suspend: bool) -> HelperResponse {
    HelperResponse::err("действия с процессами поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn empty_working_set(_pid: u32, _s: u64, _e: &Option<String>) -> HelperResponse {
    HelperResponse::err("действия с процессами поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn set_eco_qos(_pid: u32, _s: u64, _e: &Option<String>) -> HelperResponse {
    HelperResponse::err("действия с процессами поддерживаются только в Windows")
}

// ------------------------- services (Windows API) -------------------------

#[cfg(windows)]
fn open_scm() -> Result<windows::Win32::System::Services::SC_HANDLE, String> {
    use windows::Win32::System::Services::{OpenSCManagerW, SC_MANAGER_ALL_ACCESS};
    use windows::core::PCWSTR;
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
        .map_err(|e| format!("OpenSCManager: {}", e))
}

#[cfg(windows)]
fn query_service_startup(name: &str) -> HelperResponse {
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenServiceW, QueryServiceConfigW, QUERY_SERVICE_CONFIGW,
        SERVICE_QUERY_CONFIG,
    };
    use windows::core::PCWSTR;
    let scm = match open_scm() {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let wide = wide(name);
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return HelperResponse::err(format!("служба '{}' не найдена или нет прав: {}", name, e));
        }
    };
    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
    let mut buf = vec![0u8; needed.max(4096) as usize];
    let result = unsafe {
        QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            buf.len() as u32,
            &mut needed,
        )
    };
    let startup = if result.is_ok() {
        let cfg = buf.as_ptr() as *const QUERY_SERVICE_CONFIGW;
        Some(unsafe { (*cfg).dwStartType.0 })
    } else {
        None
    };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    match startup {
        Some(s) => HelperResponse::ok_with(
            format!("тип запуска службы '{}': {}", name, s),
            serde_json::json!({"start_type": s}),
        ),
        None => HelperResponse::err(format!("не удалось прочитать конфигурацию службы '{}'", name)),
    }
}

#[cfg(windows)]
fn stop_service(name: &str) -> HelperResponse {
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenServiceW, QueryServiceStatus, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    };
    use windows::core::PCWSTR;
    let scm = match open_scm() {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let wide = wide(name);
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS | windows::Win32::System::Services::SERVICE_STOP) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return HelperResponse::err(format!("служба '{}' не найдена или нет прав: {}", name, e));
        }
    };
    let mut status = SERVICE_STATUS::default();
    let stopped = if unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) }.is_ok() {
        // Wait up to 15 seconds.
        let mut ok = false;
        for _ in 0..30 {
            let mut st = SERVICE_STATUS::default();
            if unsafe { QueryServiceStatus(svc, &mut st) }.is_ok() {
                if st.dwCurrentState == SERVICE_STOPPED {
                    ok = true;
                    break;
                }
                if st.dwCurrentState != SERVICE_STOP_PENDING {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        ok
    } else {
        // Maybe already stopped.
        let mut st = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(svc, &mut st) }.is_ok() && st.dwCurrentState == SERVICE_STOPPED
    };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    if stopped {
        HelperResponse::ok(format!("служба '{}' остановлена", name))
    } else {
        HelperResponse::err(format!("не удалось остановить службу '{}' (возможно, она уже остановлена или её нельзя остановить)", name))
    }
}

#[cfg(windows)]
fn start_service(name: &str) -> HelperResponse {
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenServiceW, StartServiceW, SERVICE_QUERY_STATUS, SERVICE_START,
    };
    use windows::core::PCWSTR;
    let scm = match open_scm() {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let wide = wide(name);
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS | SERVICE_START) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return HelperResponse::err(format!("служба '{}' не найдена или нет прав: {}", name, e));
        }
    };
    let result = unsafe { StartServiceW(svc, None) };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    match result {
        Ok(()) => HelperResponse::ok(format!("служба '{}' запущена", name)),
        Err(e) => HelperResponse::err(format!("не удалось запустить службу '{}': {}", name, e)),
    }
}

#[cfg(windows)]
fn set_service_startup(name: &str, start_type: u32, msg: &str) -> HelperResponse {
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, OpenServiceW, ENUM_SERVICE_TYPE,
        SERVICE_CHANGE_CONFIG, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_START_TYPE,
    };
    use windows::core::PCWSTR;
    let scm = match open_scm() {
        Ok(h) => h,
        Err(e) => return HelperResponse::err(e),
    };
    let wide = wide(name);
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_CHANGE_CONFIG) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            return HelperResponse::err(format!("служба '{}' не найдена или нет прав: {}", name, e));
        }
    };
    let result = unsafe {
        ChangeServiceConfigW(
            svc,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start_type),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    match result {
        Ok(()) => HelperResponse::ok(format!("{}: {}", name, msg)),
        Err(e) => HelperResponse::err(format!(
            "не удалось изменить тип запуска службы '{}': {}",
            name, e
        )),
    }
}

#[cfg(not(windows))]
fn query_service_startup(_name: &str) -> HelperResponse {
    HelperResponse::err("службы поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn stop_service(_name: &str) -> HelperResponse {
    HelperResponse::err("службы поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn start_service(_name: &str) -> HelperResponse {
    HelperResponse::err("службы поддерживаются только в Windows")
}
#[cfg(not(windows))]
fn set_service_startup(_name: &str, _t: u32, _m: &str) -> HelperResponse {
    HelperResponse::err("службы поддерживаются только в Windows")
}
