//! TOML rules: known processes, publishers, cleanup paths.

use crate::model::Category;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanupLevel {
    Safe,
    Recreatable,
    Tool,
    User,
    Forbidden,
}

impl CleanupLevel {
    pub fn label(&self) -> &'static str {
        match self {
            CleanupLevel::Safe => "безопасно",
            CleanupLevel::Recreatable => "пересоздаётся",
            CleanupLevel::Tool => "через штатный инструмент",
            CleanupLevel::User => "решает пользователь",
            CleanupLevel::Forbidden => "запрещено",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProcessRule {
    pub name: String,
    pub app: String,
    pub category: Category,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub suggestion: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub explanation: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CleanupRule {
    pub id: String,
    pub level: CleanupLevel,
    pub pattern: String,
    pub description: String,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub cost: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Rules {
    #[serde(default)]
    pub meta: RulesMeta,
    #[serde(default)]
    pub process: Vec<ProcessRule>,
    #[serde(default)]
    pub cleanup: Vec<CleanupRule>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RulesMeta {
    #[serde(default)]
    pub known_publishers: Vec<String>,
}

impl Rules {
    /// Find the rules directory: env override, ./rules, exe_dir/rules, workspace rules.
    pub fn find_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("RUSTRAM_RULES_DIR") {
            let p = PathBuf::from(dir);
            if p.is_dir() {
                return p;
            }
        }
        let mut candidates: Vec<PathBuf> = Vec::new();
        candidates.push(PathBuf::from("rules"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("rules"));
                if let Some(up1) = dir.parent() {
                    candidates.push(up1.join("rules"));
                    if let Some(up2) = up1.parent() {
                        candidates.push(up2.join("rules"));
                    }
                }
            }
        }
        // workspace root relative to compile-time manifest dir
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(root) = manifest.parent().and_then(|p| p.parent()) {
            candidates.push(root.join("rules"));
        }
        for c in &candidates {
            if c.is_dir() {
                return c.clone();
            }
        }
        PathBuf::from("rules")
    }

    /// Load rules from disk. Missing files mean defaults; malformed TOML is
    /// an error rather than an empty rule set.
    pub fn load() -> anyhow::Result<Rules> {
        Self::load_from(&Self::find_dir())
    }

    pub fn load_default() -> Rules {
        Self::load().unwrap_or_else(|e| {
            eprintln!(
                "RustRam: не удалось загрузить правила: {:#}. Используются правила по умолчанию.",
                e
            );
            Rules::default()
        })
    }

    pub fn load_from(dir: &Path) -> anyhow::Result<Rules> {
        let mut rules: Rules = Rules::default();
        let proc_path = dir.join("processes.toml");
        if proc_path.exists() {
            let parsed: Rules = toml::from_str(&std::fs::read_to_string(&proc_path)?)?;
            rules.meta = parsed.meta;
            rules.process = parsed.process;
        }
        let cleanup_path = dir.join("cleanup.toml");
        if cleanup_path.exists() {
            #[derive(Deserialize)]
            struct CleanupFile {
                #[serde(default)]
                cleanup: Vec<CleanupRule>,
            }
            let parsed: CleanupFile = toml::from_str(&std::fs::read_to_string(&cleanup_path)?)?;
            rules.cleanup = parsed.cleanup;
        }
        Ok(rules)
    }

    pub fn process_rule(&self, name: &str) -> Option<&ProcessRule> {
        let lower = name.trim().to_lowercase();
        self.process.iter().find(|r| r.name.to_lowercase() == lower)
    }

    pub fn cleanup_rule(&self, id: &str) -> Option<&CleanupRule> {
        self.cleanup.iter().find(|r| r.id == id)
    }
}
