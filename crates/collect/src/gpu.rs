//! GPU video memory usage via DXGI (WDDM 2.0+, Windows 10 1709+).

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct GpuMemory {
    pub name: String,
    /// Dedicated video memory reported by the adapter driver.
    pub dedicated_total: u64,
    /// Dedicated video memory currently in use.
    pub dedicated_used: u64,
    /// Shared system memory currently used by the adapter.
    pub shared_used: u64,
    /// Shared system memory available to the adapter.
    pub shared_total: u64,
    /// Current dedicated memory budget set by Windows.
    pub budget: u64,
}

#[cfg(windows)]
pub fn gpu_memory() -> Vec<GpuMemory> {
    use windows::core::Interface;
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter1, IDXGIAdapter3, IDXGIFactory1,
        DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL,
        DXGI_QUERY_VIDEO_MEMORY_INFO,
    };

    let mut out = Vec::new();
    unsafe {
        let factory: IDXGIFactory1 = match CreateDXGIFactory1() {
            Ok(f) => f,
            Err(_) => return out,
        };
        let mut index = 0u32;
        loop {
            let adapter1: IDXGIAdapter1 = match factory.EnumAdapters1(index) {
                Ok(a) => a,
                Err(_) => break,
            };
            index += 1;
            let desc = match adapter1.GetDesc1() {
                Ok(d) => d,
                Err(_) => continue,
            };
            let dedicated_total = desc.DedicatedVideoMemory as u64;
            if dedicated_total == 0 {
                // Software adapters (Microsoft Basic Render Driver) and adapters
                // without dedicated memory are not useful here.
                continue;
            }
            let name_end = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let name = String::from_utf16_lossy(&desc.Description[..name_end])
                .trim()
                .to_string();
            let adapter3: IDXGIAdapter3 = match adapter1.cast() {
                Ok(a) => a,
                Err(_) => continue,
            };
            let mut local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            let mut non_local = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            let _ = adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut local);
            let _ =
                adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, &mut non_local);
            out.push(GpuMemory {
                name,
                dedicated_total,
                dedicated_used: local.CurrentUsage,
                shared_used: non_local.CurrentUsage,
                shared_total: desc.SharedSystemMemory as u64,
                budget: local.Budget,
            });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn gpu_memory() -> Vec<GpuMemory> {
    Vec::new()
}
