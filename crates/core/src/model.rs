use serde::{Deserialize, Serialize};

/// A web search snippet (untrusted data).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Snippet {
    pub title: String,
    pub url: String,
    pub snippet: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SystemCritical,
    SystemOptional,
    Application,
    BackgroundHelper,
    Unknown,
}

impl Category {
    pub fn label(&self) -> &'static str {
        match self {
            Category::SystemCritical => "системный критичный",
            Category::SystemOptional => "системный необязательный",
            Category::Application => "приложение",
            Category::BackgroundHelper => "фоновый помощник",
            Category::Unknown => "неизвестный",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SignatureInfo {
    pub signed: bool,
    pub valid: bool,
    pub signer: Option<String>,
    pub publisher: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub user: Option<String>,
    /// Unix time of process start, seconds.
    pub start_time: u64,
    pub working_set: u64,
    pub private_bytes: u64,
    /// Commit (pagefile-backed private bytes).
    pub commit: u64,
    pub cpu_percent: f32,
    pub disk_bytes_per_sec: u64,
    pub signature: SignatureInfo,
    pub sha256: Option<String>,
    pub services: Vec<String>,
    pub autostart: bool,
    pub autostart_names: Vec<String>,
    pub scheduled_tasks: Vec<String>,
    pub category: Category,
    /// Display name of the application (for grouping).
    pub app: String,
    pub connections: Vec<ConnectionInfo>,
    pub risk_score: i32,
    pub known: bool,
    pub description: Option<String>,
}

impl ProcessInfo {
    pub fn facts(&self) -> Facts {
        Facts {
            pid: self.pid,
            name: self.name.clone(),
            exe: self.exe.clone(),
            cmdline: self.cmdline.clone(),
            publisher: self.signature.publisher.clone(),
            signed: self.signature.signed,
            signature_valid: self.signature.valid,
            sha256: self.sha256.clone(),
            user: self.user.clone(),
            services: self.services.clone(),
            autostart: self.autostart,
            category: self.category,
            working_set: self.working_set,
            private_bytes: self.private_bytes,
            cpu_percent: self.cpu_percent,
            risk_score: self.risk_score,
            risk_reasons: Vec::new(),
            connections: self.connections.clone(),
        }
    }
}

/// Sanitized, compact set of facts sent to a model or stored in a report.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Facts {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub publisher: Option<String>,
    pub signed: bool,
    pub signature_valid: bool,
    pub sha256: Option<String>,
    pub user: Option<String>,
    pub services: Vec<String>,
    pub autostart: bool,
    pub category: Category,
    pub working_set: u64,
    pub private_bytes: u64,
    pub cpu_percent: f32,
    pub risk_score: i32,
    pub risk_reasons: Vec<String>,
    pub connections: Vec<ConnectionInfo>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppGroup {
    pub app: String,
    pub category: Category,
    pub processes: Vec<u32>,
    pub count: usize,
    pub working_set: u64,
    pub private_bytes: u64,
    pub max_risk: i32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct MemoryBreakdown {
    pub total_physical: u64,
    pub available_physical: u64,
    pub used_physical: u64,
    pub cached: u64,
    pub commit_total: u64,
    pub commit_limit: u64,
    pub paged_pool: u64,
    pub nonpaged_pool: u64,
    pub pagefile_total: u64,
    pub pagefile_free: u64,
    pub process_working_set_sum: u64,
    pub process_private_sum: u64,
    pub process_count: usize,
}
