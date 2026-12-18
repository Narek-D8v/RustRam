//! Collection: processes, memory, signatures, connections, services, autostart.

pub mod autostart;
pub mod gpu;
pub mod memory;
pub mod network;
pub mod services;
pub mod signature;
pub mod startup;

use anyhow::Result;
use rustram_core::model::{AppGroup, ProcessInfo};
use rustram_core::{assess_process, Category, MemoryBreakdown, Rules, SignatureInfo, Store};
use std::collections::HashMap;

pub use autostart::{list_autostart, AutostartEntry};
pub use gpu::{gpu_memory, GpuMemory};
pub use memory::{process_memory, system_memory, ProcMemory};
pub use services::{list_services, ServiceInfo};
pub use startup::{audit_startup, collect_startup, profile_matches, StartupEntry};
pub use signature::{inspect_file_cached, sha256_file, sha256_prefix};

#[derive(Clone, Debug)]
pub struct CollectOptions {
    /// Read signature, publisher and compute SHA-256 of executable files.
    pub expensive: bool,
    pub include_network: bool,
    pub include_tasks: bool,
    pub cpu_sample_ms: u64,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            expensive: true,
            include_network: true,
            include_tasks: false,
            cpu_sample_ms: 400,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub processes: Vec<ProcessInfo>,
    pub groups: Vec<AppGroup>,
    pub memory: MemoryBreakdown,
    pub idle_seconds: u64,
    pub autostart_entries: Vec<AutostartEntry>,
}

impl Snapshot {
    pub fn total_private(&self) -> u64 {
        self.processes.iter().map(|p| p.private_bytes).sum()
    }
    pub fn total_working_set(&self) -> u64 {
        self.processes.iter().map(|p| p.working_set).sum()
    }
}

/// Seconds since the last keyboard/mouse input.
#[cfg(windows)]
pub fn idle_seconds() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    let ok = unsafe { GetLastInputInfo(&mut info) }.as_bool();
    if !ok {
        return 0;
    }
    let tick = unsafe { GetTickCount() };
    let idle_ms = tick.wrapping_sub(info.dwTime);
    (idle_ms / 1000) as u64
}

#[cfg(not(windows))]
pub fn idle_seconds() -> u64 {
    0
}

/// Collect a full snapshot with rules. `store` enables the file-hash cache.
pub fn snapshot(opts: &CollectOptions, store: Option<&Store>) -> Result<Snapshot> {
    use sysinfo::{ProcessesToUpdate, System, Users};

    let rules = Rules::load_default();

    let mut sys = System::new_all();
    if opts.cpu_sample_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(opts.cpu_sample_ms));
        sys.refresh_processes(ProcessesToUpdate::All, true);
    }
    let users = Users::new_with_refreshed_list();

    let autostart_entries = list_autostart();
    let tasks = if opts.include_tasks {
        autostart::list_tasks()
    } else {
        Vec::new()
    };
    let services = list_services();
    let services_map = services::services_by_pid(&services);
    let conns = if opts.include_network {
        network::connections_by_pid()
    } else {
        HashMap::new()
    };

    // pid -> name for parent lookup
    let mut names: HashMap<u32, String> = HashMap::new();
    for (pid, p) in sys.processes() {
        names.insert(pid.as_u32(), p.name().to_string_lossy().to_string());
    }

    let mut file_memo: HashMap<String, (Option<String>, SignatureInfo)> = HashMap::new();
    let idle = idle_seconds();
    let mut processes: Vec<ProcessInfo> = Vec::new();

    for (pid, p) in sys.processes() {
        let pid_u32 = pid.as_u32();
        let name = p.name().to_string_lossy().to_string();
        if name.is_empty() {
            continue;
        }
        let exe = p.exe().map(|e| e.to_string_lossy().to_string());
        let cmdline = p
            .cmd()
            .iter()
            .map(|c| c.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let user = p
            .user_id()
            .and_then(|uid| users.get_user_by_id(uid))
            .map(|u| u.name().to_string());
        let start_time = p.start_time();
        let parent_pid = p.parent().map(|pp| pp.as_u32());
        let parent_name = parent_pid.and_then(|pp| names.get(&pp).cloned());

        // Prefer Windows API counters (private bytes / commit); fallback to sysinfo.
        let mem = process_memory(pid_u32);
        let working_set = mem
            .as_ref()
            .map(|m| m.working_set)
            .unwrap_or_else(|| p.memory());
        let private_bytes = mem
            .as_ref()
            .map(|m| m.private_bytes)
            .unwrap_or_else(|| p.memory());
        let commit = mem
            .as_ref()
            .map(|m| m.commit)
            .unwrap_or_else(|| p.virtual_memory());

        let (sha256, signature) = if opts.expensive {
            if let Some(ref exe_path) = exe {
                let path = std::path::Path::new(exe_path);
                if path.is_file() {
                    inspect_file_cached(path, store, &mut file_memo)
                } else {
                    (None, SignatureInfo::default())
                }
            } else {
                (None, SignatureInfo::default())
            }
        } else {
            (None, SignatureInfo::default())
        };

        let rule = rules.process_rule(&name);
        let mut category = rule.map(|r| r.category).unwrap_or(Category::Unknown);
        // Hard-coded protection wins over rules.
        if rustram_core::is_critical_process(&name) {
            category = Category::SystemCritical;
        }
        let app = rule
            .map(|r| r.app.clone())
            .unwrap_or_else(|| format!("{} (неизвестно)", name));
        let known = rule.is_some();
        let description = rule.and_then(|r| r.description.clone());

        let autostart_names = autostart::matching_autostart(&autostart_entries, exe.as_deref(), &name);
        let scheduled_tasks = autostart::matching_tasks(&tasks, exe.as_deref(), &name);

        let mut proc = ProcessInfo {
            pid: pid_u32,
            parent_pid,
            parent_name,
            name,
            exe,
            cmdline,
            user,
            start_time,
            working_set,
            private_bytes,
            commit,
            cpu_percent: p.cpu_usage(),
            disk_bytes_per_sec: 0,
            signature,
            sha256,
            services: services_map.get(&pid_u32).cloned().unwrap_or_default(),
            autostart: !autostart_names.is_empty(),
            autostart_names,
            scheduled_tasks,
            category,
            app,
            connections: conns.get(&pid_u32).cloned().unwrap_or_default(),
            risk_score: 0,
            known,
            description,
        };
        let assessment = assess_process(&proc, &rules.meta.known_publishers, idle);
        proc.risk_score = assessment.score;
        processes.push(proc);
    }

    processes.sort_by(|a, b| b.private_bytes.cmp(&a.private_bytes));

    let mut memory = system_memory();
    memory.process_working_set_sum = processes.iter().map(|p| p.working_set).sum();
    memory.process_private_sum = processes.iter().map(|p| p.private_bytes).sum();
    memory.process_count = processes.len();

    let groups = group_by_app(&processes);

    Ok(Snapshot {
        processes,
        groups,
        memory,
        idle_seconds: idle,
        autostart_entries,
    })
}

/// Group processes by application (browser tab processes collapse to one line).
pub fn group_by_app(processes: &[ProcessInfo]) -> Vec<AppGroup> {
    let mut map: HashMap<String, AppGroup> = HashMap::new();
    for p in processes {
        let entry = map.entry(p.app.clone()).or_insert_with(|| AppGroup {
            app: p.app.clone(),
            category: p.category,
            processes: Vec::new(),
            count: 0,
            working_set: 0,
            private_bytes: 0,
            max_risk: 0,
        });
        entry.processes.push(p.pid);
        entry.count += 1;
        entry.working_set += p.working_set;
        entry.private_bytes += p.private_bytes;
        entry.max_risk = entry.max_risk.max(p.risk_score);
        if p.category == Category::Unknown {
            entry.category = Category::Unknown;
        }
    }
    let mut groups: Vec<AppGroup> = map.into_values().collect();
    groups.sort_by(|a, b| b.private_bytes.cmp(&a.private_bytes));
    groups
}

/// Identity used to re-check a PID before an action.
#[derive(Clone, Debug)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub exe: Option<String>,
    pub start_time: u64,
}

/// Query exe path and creation time for a PID via Windows API.
#[cfg(windows)]
pub fn process_identity(pid: u32) -> Option<ProcessIdentity> {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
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
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }
    let start_time = if ok {
        let ft = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
        const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
        ft.saturating_sub(EPOCH_DIFF) / 10_000_000
    } else {
        0
    };
    Some(ProcessIdentity {
        pid,
        exe,
        start_time,
    })
}

#[cfg(not(windows))]
pub fn process_identity(pid: u32) -> Option<ProcessIdentity> {
    Some(ProcessIdentity {
        pid,
        exe: None,
        start_time: 0,
    })
}

/// Find processes matching a name (case-insensitive, with or without .exe).
pub fn match_by_name<'a>(processes: &'a [ProcessInfo], query: &str) -> Vec<&'a ProcessInfo> {
    let q = query.trim().to_lowercase();
    let q_exe = if q.ends_with(".exe") { q.clone() } else { format!("{}.exe", q) };
    processes
        .iter()
        .filter(|p| {
            let n = p.name.to_lowercase();
            n == q || n == q_exe || p.app.to_lowercase() == q
        })
        .collect()
}
