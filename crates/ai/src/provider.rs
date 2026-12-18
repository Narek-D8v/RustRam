//! Two adapters: OpenAI-compatible and Anthropic.

use async_trait::async_trait;
use std::time::Duration;

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn is_local(&self) -> bool;
    async fn complete(&self, system: &str, user: &str) -> anyhow::Result<String>;
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

pub struct OpenAiProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
    local: bool,
    client: reqwest::Client,
}

impl OpenAiProvider {
    pub fn new(name: &str, base_url: &str, model: &str, api_key: Option<String>, local: bool) -> Self {
        OpenAiProvider {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            api_key,
            local,
            client: http_client(),
        }
    }
}

#[async_trait]
impl LlmProvider for OpenAiProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_local(&self) -> bool {
        self.local
    }

    async fn complete(&self, system: &str, user: &str) -> anyhow::Result<String> {
        let url = format!("{}/chat/completions", self.base_url);
        let body = serde_json::json!({
            "model": self.model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ]
        });
        let mut req = self.client.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("{}: ошибка сети: {}", self.name, e))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let brief: String = text.chars().take(400).collect();
            anyhow::bail!("{}: HTTP {}: {}", self.name, status.as_u16(), brief);
        }
        let json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("{}: неверный JSON ответа: {}", self.name, e))?;
        let content = json
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("{}: в ответе нет choices[0].message.content", self.name))?;
        Ok(content.to_string())
    }
}

pub struct AnthropicProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: String,
    local: bool,
    client: reqwest::Client,
}

impl AnthropicProvider {
    pub fn new(name: &str, base_url: &str, model: &str, api_key: String, local: bool) -> Self {
        AnthropicProvider {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            api_key,
            local,
            client: http_client(),
        }
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_local(&self) -> bool {
        self.local
    }

    async fn complete(&self, system: &str, user: &str) -> anyhow::Result<String> {
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0.1,
            "system": system,
            "messages": [{"role": "user", "content": user}]
        });
        let resp = self
            .client
            .post(&self.base_url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("{}: ошибка сети: {}", self.name, e))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let brief: String = text.chars().take(400).collect();
            anyhow::bail!("{}: HTTP {}: {}", self.name, status.as_u16(), brief);
        }
        let json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("{}: неверный JSON ответа: {}", self.name, e))?;
        if let Some(blocks) = json.pointer("/content").and_then(|v| v.as_array()) {
            for b in blocks {
                if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                        return Ok(t.to_string());
                    }
                }
            }
        }
        anyhow::bail!("{}: в ответе нет блока text", self.name)
    }
}

/// Ask the provider for its model list (best effort, for the settings UI).
pub async fn list_models(
    name: &str,
    cfg: &rustram_core::config::AiConfig,
) -> anyhow::Result<Vec<String>> {
    let pcfg = cfg
        .providers
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("провайдер '{}' не найден в конфиге", name))?;
    let key = rustram_core::secrets::get_api_key(name, Some(pcfg));
    list_models_for(name, pcfg, key).await
}

/// List models using an explicit provider config. This supports UI cards that
/// have not been saved to config.toml yet.
pub async fn list_models_for(
    name: &str,
    pcfg: &rustram_core::config::ProviderConfig,
    api_key: Option<String>,
) -> anyhow::Result<Vec<String>> {
    let base = pcfg.base_url_or_default();
    let client = http_client();
    let (url, req) = match pcfg.kind.as_str() {
        "anthropic" => {
            let root = base.trim_end_matches('/').trim_end_matches("/messages");
            let url = format!("{}/models?limit=100", root);
            let key = api_key.ok_or_else(|| anyhow::anyhow!("нет API-ключа для '{}'", name))?;
            let req = client
                .get(&url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01");
            (url, req)
        }
        _ => {
            let root = base.trim_end_matches('/').trim_end_matches("/chat/completions");
            let url = format!("{}/models", root);
            let mut req = client.get(&url);
            if let Some(key) = api_key {
                req = req.bearer_auth(key);
            }
            (url, req)
        }
    };
    let _ = url;
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("{}: ошибка сети: {}", name, e))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("{}: HTTP {}: {}", name, status.as_u16(), text.chars().take(200).collect::<String>());
    }
    let json: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("{}: неверный JSON списка моделей: {}", name, e))?;
    let arr = json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            out.push(id.to_string());
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Build a provider from an explicit config payload (used by settings UI
/// before the provider is saved).
pub fn build_provider_from_config(
    name: &str,
    pcfg: &rustram_core::config::ProviderConfig,
    api_key: Option<String>,
) -> anyhow::Result<Box<dyn LlmProvider>> {
    if pcfg.model.trim().is_empty() {
        anyhow::bail!("для провайдера '{}' не указана модель", name);
    }
    let base_url = pcfg.base_url_or_default();
    let local = pcfg.is_local();
    match pcfg.kind.as_str() {
        "openai" => {
            if !local && api_key.is_none() {
                anyhow::bail!(
                    "нет API-ключа для '{}' (сохраните ключ или задайте переменную окружения)",
                    name
                );
            }
            Ok(Box::new(OpenAiProvider::new(name, &base_url, &pcfg.model, api_key, local)))
        }
        "anthropic" => {
            let key = api_key.ok_or_else(|| anyhow::anyhow!("нет API-ключа для '{}'", name))?;
            Ok(Box::new(AnthropicProvider::new(name, &base_url, &pcfg.model, key, local)))
        }
        other => anyhow::bail!("неизвестный тип адаптера '{}' у провайдера '{}'", other, name),
    }
}

/// Build a provider from config by name.
pub fn build_provider(
    name: &str,
    cfg: &rustram_core::config::AiConfig,
) -> anyhow::Result<Box<dyn LlmProvider>> {
    let pcfg = cfg
        .providers
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("провайдер '{}' не найден в конфиге", name))?;
    if pcfg.model.trim().is_empty() {
        anyhow::bail!("для провайдера '{}' не указана модель в конфиге", name);
    }
    let base_url = pcfg.base_url_or_default();
    let local = pcfg.is_local();
    match pcfg.kind.as_str() {
        "openai" => {
            let key = rustram_core::secrets::get_api_key(name, Some(pcfg));
            if !local && key.is_none() {
                anyhow::bail!(
                    "нет API-ключа для '{}' (задайте через `rustram secrets set {}` или переменную окружения)",
                    name,
                    name
                );
            }
            Ok(Box::new(OpenAiProvider::new(
                name,
                &base_url,
                &pcfg.model,
                key,
                local,
            )))
        }
        "anthropic" => {
            let key = rustram_core::secrets::get_api_key(name, Some(pcfg))
                .ok_or_else(|| anyhow::anyhow!("нет API-ключа для '{}'", name))?;
            Ok(Box::new(AnthropicProvider::new(
                name,
                &base_url,
                &pcfg.model,
                key,
                local,
            )))
        }
        other => anyhow::bail!("неизвестный тип адаптера '{}' у провайдера '{}'", other, name),
    }
}
