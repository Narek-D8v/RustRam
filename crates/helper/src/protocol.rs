//! Fixed helper protocol. The elevated process accepts only these commands.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    QueryServiceStartup {
        name: String,
    },
    StopService {
        name: String,
    },
    StartService {
        name: String,
    },
    DisableService {
        name: String,
    },
    EnableService {
        name: String,
    },
    RestoreServiceStartup {
        name: String,
        start_type: u32,
    },
    DisableAutostart {
        hive: String,
        key: String,
        value_name: String,
    },
    RestoreAutostart {
        hive: String,
        key: String,
        value_name: String,
        command: String,
    },
    KillProcess {
        pid: u32,
        expected_start_time: u64,
        expected_exe: Option<String>,
    },
    SuspendProcess {
        pid: u32,
        expected_start_time: u64,
        expected_exe: Option<String>,
    },
    ResumeProcess {
        pid: u32,
        expected_start_time: u64,
        expected_exe: Option<String>,
    },
    EmptyWorkingSet {
        pid: u32,
        expected_start_time: u64,
        expected_exe: Option<String>,
    },
    SetEcoQos {
        pid: u32,
        expected_start_time: u64,
        expected_exe: Option<String>,
    },
    RunCleanupTool {
        tool: String,
    },
}

impl HelperRequest {
    /// Actions that need administrator rights.
    pub fn requires_admin(&self) -> bool {
        match self {
            HelperRequest::DisableAutostart { hive, .. }
            | HelperRequest::RestoreAutostart { hive, .. } => {
                !hive.eq_ignore_ascii_case("HKCU")
            }
            HelperRequest::QueryServiceStartup { .. }
            | HelperRequest::StopService { .. }
            | HelperRequest::StartService { .. }
            | HelperRequest::DisableService { .. }
            | HelperRequest::EnableService { .. }
            | HelperRequest::RestoreServiceStartup { .. }
            | HelperRequest::RunCleanupTool { .. } => true,
            // Process operations may need elevation if the process belongs to
            // another user or is protected. Try directly when not elevated.
            HelperRequest::KillProcess { .. }
            | HelperRequest::SuspendProcess { .. }
            | HelperRequest::ResumeProcess { .. }
            | HelperRequest::EmptyWorkingSet { .. }
            | HelperRequest::SetEcoQos { .. } => false,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            HelperRequest::QueryServiceStartup { .. } => "query_service_startup",
            HelperRequest::StopService { .. } => "stop_service",
            HelperRequest::StartService { .. } => "start_service",
            HelperRequest::DisableService { .. } => "disable_service",
            HelperRequest::EnableService { .. } => "enable_service",
            HelperRequest::RestoreServiceStartup { .. } => "restore_service_startup",
            HelperRequest::DisableAutostart { .. } => "disable_autostart",
            HelperRequest::RestoreAutostart { .. } => "restore_autostart",
            HelperRequest::KillProcess { .. } => "kill_process",
            HelperRequest::SuspendProcess { .. } => "suspend_process",
            HelperRequest::ResumeProcess { .. } => "resume_process",
            HelperRequest::EmptyWorkingSet { .. } => "empty_working_set",
            HelperRequest::SetEcoQos { .. } => "set_eco_qos",
            HelperRequest::RunCleanupTool { .. } => "run_cleanup_tool",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HelperResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

impl HelperResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        HelperResponse {
            ok: true,
            message: message.into(),
            data: None,
        }
    }
    pub fn ok_with(message: impl Into<String>, data: serde_json::Value) -> Self {
        HelperResponse {
            ok: true,
            message: message.into(),
            data: Some(data),
        }
    }
    pub fn err(message: impl Into<String>) -> Self {
        HelperResponse {
            ok: false,
            message: message.into(),
            data: None,
        }
    }
}

/// Fixed allowlist of cleanup tools the helper may run.
pub fn cleanup_tool_command(tool: &str) -> Option<(&'static str, Vec<&'static str>)> {
    match tool {
        "dism_component_cleanup" => Some((
            "DISM.exe",
            vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
        )),
        "cleanmgr_c" => Some(("cleanmgr.exe", vec!["/d", "C:"])),
        "docker_system_prune" => Some(("docker.exe", vec!["system", "prune", "-f"])),
        "powercfg_h_off" => Some(("powercfg.exe", vec!["/h", "off"])),
        _ => None,
    }
}
