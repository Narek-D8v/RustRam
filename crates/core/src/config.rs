//! Application config (models are kept in TOML, not in code).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GeneralConfig {
    /// Local-only mode: cloud providers and web search are disabled.
    #[serde(default)]
    pub local_only: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        GeneralConfig { local_only: false }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProviderConfig {
    /// "openai" or "anthropic"
    pub kind: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: String,
    /// Optional environment variable with the API key.
    #[serde(default)]
    pub api_key_env: Option<String>,
}

impl ProviderConfig {
    pub fn base_url_or_default(&self) -> String {
        if let Some(url) = &self.base_url {
            if !url.is_empty() {
                return url.trim_end_matches('/').to_string();
            }
        }
        match self.kind.as_str() {
            "anthropic" => "https://api.anthropic.com/v1/messages".to_string(),
            _ => "https://api.openai.com/v1".to_string(),
        }
    }

    pub fn is_local(&self) -> bool {
        let url = self.base_url_or_default().to_lowercase();
        url.contains("localhost") || url.contains("127.0.0.1") || url.contains("[::1]")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AiConfig {
    #[serde(default = "default_provider_name")]
    pub default: String,
    #[serde(default)]
    pub fallback: Vec<String>,
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderConfig>,
}

fn default_provider_name() -> String {
    "local".to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IntelConfig {
    #[serde(default = "yes")]
    pub virustotal: bool,
    #[serde(default = "yes")]
    pub brave: bool,
    #[serde(default)]
    pub tavily: bool,
    #[serde(default)]
    pub searxng_url: String,
    #[serde(default)]
    pub searxng: bool,
}

fn yes() -> bool {
    true
}

impl Default for IntelConfig {
    fn default() -> Self {
        IntelConfig {
            virustotal: true,
            brave: true,
            tavily: false,
            searxng_url: String::new(),
            searxng: false,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub ai: Option<AiConfig>,
    #[serde(default)]
    pub intel: IntelConfig,
}

impl AppConfig {
    pub fn ai(&self) -> AiConfig {
        self.ai.clone().unwrap_or_else(default_ai_config)
    }

    pub fn config_path() -> PathBuf {
        if let Ok(p) = std::env::var("RUSTRAM_CONFIG") {
            return PathBuf::from(p);
        }
        let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".into());
        PathBuf::from(base).join("RustRam").join("config.toml")
    }

    /// Load config. A missing file means defaults; a malformed file is an
    /// error so callers can tell the user instead of silently losing settings.
    pub fn load() -> anyhow::Result<AppConfig> {
        let path = Self::config_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|e| anyhow::anyhow!("конфиг {} некорректен: {}", path.display(), e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AppConfig::default()),
            Err(e) => Err(anyhow::anyhow!(
                "не удалось прочитать конфиг {}: {}",
                path.display(),
                e
            )),
        }
    }

    /// Tolerant variant for CLI/background paths. Prints a warning so a
    /// malformed config is never completely silent.
    pub fn load_or_default() -> AppConfig {
        Self::load().unwrap_or_else(|e| {
            eprintln!("RustRam: {}. Используются настройки по умолчанию.", e);
            AppConfig::default()
        })
    }

    pub fn save(&self) -> anyhow::Result<PathBuf> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        std::fs::write(&path, text)?;
        Ok(path)
    }

    /// Ensure the config file exists with the default template.
    pub fn ensure_exists() -> anyhow::Result<PathBuf> {
        let path = Self::config_path();
        if !path.exists() {
            let cfg = AppConfig::template();
            cfg.save()?;
        }
        Ok(path)
    }

    pub fn template() -> AppConfig {
        AppConfig {
            general: GeneralConfig::default(),
            ai: Some(default_ai_config()),
            intel: IntelConfig::default(),
        }
    }
}

pub fn default_ai_config() -> AiConfig {
    let mut providers = BTreeMap::new();
    providers.insert(
        "local".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("http://localhost:11434/v1".into()),
            model: "llama3.1:8b".into(),
            api_key_env: None,
        },
    );
    providers.insert(
        "lmstudio".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("http://localhost:1234/v1".into()),
            model: "local-model".into(),
            api_key_env: None,
        },
    );
    providers.insert(
        "groq".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("https://api.groq.com/openai/v1".into()),
            model: "llama-3.3-70b-versatile".into(),
            api_key_env: Some("GROQ_API_KEY".into()),
        },
    );
    providers.insert(
        "openrouter".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("https://openrouter.ai/api/v1".into()),
            model: "openai/gpt-4o-mini".into(),
            api_key_env: Some("OPENROUTER_API_KEY".into()),
        },
    );
    providers.insert(
        "gemini".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("https://generativelanguage.googleapis.com/v1beta/openai".into()),
            model: "gemini-2.0-flash".into(),
            api_key_env: Some("GEMINI_API_KEY".into()),
        },
    );
    providers.insert(
        "nvidia".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("https://integrate.api.nvidia.com/v1".into()),
            model: "meta/llama-3.1-70b-instruct".into(),
            api_key_env: Some("NVIDIA_API_KEY".into()),
        },
    );
    providers.insert(
        "openai".to_string(),
        ProviderConfig {
            kind: "openai".into(),
            base_url: Some("https://api.openai.com/v1".into()),
            model: "gpt-4o-mini".into(),
            api_key_env: Some("OPENAI_API_KEY".into()),
        },
    );
    providers.insert(
        "claude".to_string(),
        ProviderConfig {
            kind: "anthropic".into(),
            base_url: Some("https://api.anthropic.com/v1/messages".into()),
            model: "claude-sonnet-4-5".into(),
            api_key_env: Some("ANTHROPIC_API_KEY".into()),
        },
    );
    AiConfig {
        default: "local".into(),
        fallback: vec!["groq".into(), "openrouter".into()],
        providers,
    }
}
