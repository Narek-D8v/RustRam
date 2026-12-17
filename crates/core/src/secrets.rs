//! API key storage: Windows Credential Manager via `keyring`,
//! with environment variable fallback.

use crate::config::ProviderConfig;

const SERVICE: &str = "RustRam";

pub fn set_api_key(provider: &str, key: &str) -> anyhow::Result<()> {
    let entry = keyring::Entry::new(SERVICE, &provider.to_lowercase())
        .map_err(|e| anyhow::anyhow!("keyring: {}", e))?;
    entry
        .set_password(key)
        .map_err(|e| anyhow::anyhow!("не удалось сохранить ключ: {}", e))?;
    Ok(())
}

pub fn delete_api_key(provider: &str) -> anyhow::Result<()> {
    let entry = keyring::Entry::new(SERVICE, &provider.to_lowercase())
        .map_err(|e| anyhow::anyhow!("keyring: {}", e))?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(anyhow::anyhow!("не удалось удалить ключ: {}", e)),
    }
}

pub fn has_api_key(provider: &str, cfg: Option<&ProviderConfig>) -> bool {
    get_api_key_ext(provider, cfg).is_some()
}

pub fn get_api_key(provider: &str, cfg: Option<&ProviderConfig>) -> Option<String> {
    get_api_key_ext(provider, cfg)
}

pub fn get_api_key_ext(provider: &str, cfg: Option<&ProviderConfig>) -> Option<String> {
    let provider = provider.to_lowercase();
    if let Some(cfg) = cfg {
        if let Some(env_name) = &cfg.api_key_env {
            if let Ok(v) = std::env::var(env_name) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    let env_name = format!("{}_API_KEY", provider.to_uppercase().replace('-', "_"));
    if let Ok(v) = std::env::var(&env_name) {
        if !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    if let Ok(entry) = keyring::Entry::new(SERVICE, &provider) {
        if let Ok(pw) = entry.get_password() {
            if !pw.trim().is_empty() {
                return Some(pw);
            }
        }
    }
    None
}

/// Well-known keys read by intel providers.
pub fn get_named_secret(name: &str, env_names: &[&str]) -> Option<String> {
    for env in env_names {
        if let Ok(v) = std::env::var(env) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    if let Ok(entry) = keyring::Entry::new(SERVICE, name) {
        if let Ok(pw) = entry.get_password() {
            if !pw.trim().is_empty() {
                return Some(pw);
            }
        }
    }
    None
}
