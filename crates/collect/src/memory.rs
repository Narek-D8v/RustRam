//! System memory breakdown: RAM, cache, kernel pools, commit, pagefile.

use rustram_core::MemoryBreakdown;

#[cfg(windows)]
pub fn system_memory() -> MemoryBreakdown {
    use std::mem::size_of;
    use windows::Win32::System::ProcessStatus::{
        GetPerformanceInfo, PERFORMANCE_INFORMATION,
    };
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut out = MemoryBreakdown::default();
    let mut ms = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut ms) }.is_ok() {
        out.total_physical = ms.ullTotalPhys;
        out.available_physical = ms.ullAvailPhys;
        out.used_physical = ms.ullTotalPhys.saturating_sub(ms.ullAvailPhys);
        out.pagefile_total = ms.ullTotalPageFile;
        out.pagefile_free = ms.ullAvailPageFile;
    }
    let mut pi = PERFORMANCE_INFORMATION {
        cb: size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    if unsafe { GetPerformanceInfo(&mut pi, pi.cb) }.is_ok() {
        let page = pi.PageSize as u64;
        out.cached = pi.SystemCache as u64 * page;
        out.commit_total = pi.CommitTotal as u64 * page;
        out.commit_limit = pi.CommitLimit as u64 * page;
        out.paged_pool = pi.KernelPaged as u64 * page;
        out.nonpaged_pool = pi.KernelNonpaged as u64 * page;
    }
    out
}

#[cfg(not(windows))]
pub fn system_memory() -> MemoryBreakdown {
    MemoryBreakdown::default()
}

/// Per-process memory counters (private bytes, commit, working set).
pub struct ProcMemory {
    pub working_set: u64,
    pub private_bytes: u64,
    pub commit: u64,
}

#[cfg(windows)]
pub fn process_memory(pid: u32) -> Option<ProcMemory> {
    use std::mem::size_of;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            false,
            pid,
        )
    }
    .ok()?;
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut counters as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
            counters.cb,
        )
    }
    .as_bool();
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !ok {
        return None;
    }
    Some(ProcMemory {
        working_set: counters.WorkingSetSize as u64,
        private_bytes: counters.PrivateUsage as u64,
        commit: counters.PagefileUsage as u64,
    })
}

#[cfg(not(windows))]
pub fn process_memory(pid: u32) -> Option<ProcMemory> {
    let _ = pid;
    None
}
