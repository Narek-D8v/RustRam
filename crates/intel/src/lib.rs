//! Reputation and web search: VirusTotal by hash (hash only, never the file),
//! Brave / Tavily / SearXNG for web snippets. Results are cached in SQLite.

use anyhow::{anyhow, Result};
use rustram_core::{AppConfig, Facts, Snippet, Store};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const VT_CACHE: &str = "intel_vt";
const SEARCH_CACHE: &str = "intel_search";
const VT_TTL: i64 = 7 * 24 * 3600;
const SEARCH_TTL: i64 = 24 * 3600;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VtReport {
    pub found: bool,
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub permalink: String,
    pub names: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct IntelReport {
    pub vt: Option<VtReport>,
    pub snippets: Vec<Snippet>,
    pub notes: Vec<String>,
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(8))
        .user_agent("RustRam/0.1")
        .build()
        .expect("http client")
}

fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn virustotal_key() -> Option<String> {
    rustram_core::secrets::get_named_secret("virustotal", &["VIRUSTOTAL_API_KEY", "VT_API_KEY"])
}

pub fn brave_key() -> Option<String> {
    rustram_core::secrets::get_named_secret("brave", &["BRAVE_API_KEY"])
}

pub fn tavily_key() -> Option<String> {
    rustram_core::secrets::get_named_secret("tavily", &["TAVILY_API_KEY"])
}

/// VirusTotal lookup by SHA-256. Only the hash is sent.
pub async fn lookup_hash(hash: &str) -> Result<VtReport> {
    let key = virustotal_key().ok_or_else(|| {
        anyhow!(
            "нет ключа VirusTotal (переменная VIRUSTOTAL_API_KEY или `rustram secrets set virustotal`)"
        )
    })?;
    let url = format!("https://www.virustotal.com/api/v3/files/{}", hash);
    let resp = client()
        .get(&url)
        .header("x-apikey", key)
        .send()
        .await
        .map_err(|e| anyhow!("VirusTotal: ошибка сети: {}", e))?;
    let status = resp.status();
    if status.as_u16() == 404 {
        return Ok(VtReport {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            permalink: format!("https://www.virustotal.com/gui/file/{}", hash),
            names: vec![],
        });
    }
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let brief: String = text.chars().take(300).collect();
        return Err(anyhow!("VirusTotal: HTTP {}: {}", status.as_u16(), brief));
    }
    let json: serde_json::Value = serde_json::from_str(&text)?;
    let stats = json
        .pointer("/data/attributes/last_analysis_stats")
        .cloned()
        .unwrap_or_default();
    let get = |name: &str| stats.get(name).and_then(|v| v.as_u64()).unwrap_or(0);
    let mut names = Vec::new();
    for key in ["meaningful_name", "type_description"] {
        if let Some(s) = json.pointer(&format!("/data/attributes/{}", key)).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                names.push(s.to_string());
            }
        }
    }
    Ok(VtReport {
        found: true,
        malicious: get("malicious"),
        suspicious: get("suspicious"),
        harmless: get("harmless"),
        undetected: get("undetected"),
        permalink: format!("https://www.virustotal.com/gui/file/{}", hash),
        names,
    })
}

/// Web search through the first configured source: Brave, Tavily, SearXNG.
pub async fn search_web(query: &str, cfg: &AppConfig) -> Result<(String, Vec<Snippet>)> {
    let c = &cfg.intel;
    let http = client();
    if c.brave {
        if let Some(key) = brave_key() {
            let resp = http
                .get("https://api.search.brave.com/res/v1/web/search")
                .query(&[("q", query), ("count", "5")])
                .header("X-Subscription-Token", key)
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(|e| anyhow!("Brave: ошибка сети: {}", e))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!(
                    "Brave: HTTP {}: {}",
                    status.as_u16(),
                    text.chars().take(200).collect::<String>()
                ));
            }
            let json: serde_json::Value = serde_json::from_str(&text)?;
            let mut out = Vec::new();
            if let Some(results) = json.pointer("/web/results").and_then(|v| v.as_array()) {
                for r in results.iter().take(5) {
                    out.push(Snippet {
                        title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        snippet: strip_html(r.get("description").and_then(|v| v.as_str()).unwrap_or("")),
                        source: "Brave Search".into(),
                    });
                }
            }
            return Ok(("Brave Search".into(), out));
        }
    }
    if c.tavily {
        if let Some(key) = tavily_key() {
            let body = serde_json::json!({
                "api_key": key,
                "query": query,
                "max_results": 5,
                "search_depth": "basic"
            });
            let resp = http
                .post("https://api.tavily.com/search")
                .json(&body)
                .send()
                .await
                .map_err(|e| anyhow!("Tavily: ошибка сети: {}", e))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!(
                    "Tavily: HTTP {}: {}",
                    status.as_u16(),
                    text.chars().take(200).collect::<String>()
                ));
            }
            let json: serde_json::Value = serde_json::from_str(&text)?;
            let mut out = Vec::new();
            if let Some(results) = json.get("results").and_then(|v| v.as_array()) {
                for r in results.iter().take(5) {
                    out.push(Snippet {
                        title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        snippet: r.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        source: "Tavily".into(),
                    });
                }
            }
            return Ok(("Tavily".into(), out));
        }
    }
    if c.searxng && !c.searxng_url.trim().is_empty() {
        let url = format!("{}/search", c.searxng_url.trim_end_matches('/'));
        let resp = http
            .get(&url)
            .query(&[("q", query), ("format", "json")])
            .send()
            .await
            .map_err(|e| anyhow!("SearXNG: ошибка сети: {}", e))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!(
                "SearXNG: HTTP {}: {}",
                status.as_u16(),
                text.chars().take(200).collect::<String>()
            ));
        }
        let json: serde_json::Value = serde_json::from_str(&text)?;
        let mut out = Vec::new();
        if let Some(results) = json.get("results").and_then(|v| v.as_array()) {
            for r in results.iter().take(5) {
                out.push(Snippet {
                    title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    snippet: r.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    source: "SearXNG".into(),
                });
            }
        }
        return Ok(("SearXNG".into(), out));
    }
    Err(anyhow!(
        "веб-поиск не настроен: задайте BRAVE_API_KEY, TAVILY_API_KEY и включите tavily, или searxng_url в конфиге"
    ))
}

/// Search for a process by file name and publisher.
pub async fn search_process(
    facts: &Facts,
    cfg: &AppConfig,
    store: &Store,
) -> Result<(String, Vec<Snippet>)> {
    let query = format!(
        "\"{}\" {} process Windows",
        facts.name,
        facts.publisher.clone().unwrap_or_default()
    );
    let query = query.trim().to_string();
    let cache_key = query.to_lowercase();
    if let Ok(Some(cached)) = store.get_cache(SEARCH_CACHE, &cache_key, SEARCH_TTL) {
        if let Ok(pair) = serde_json::from_str::<(String, Vec<Snippet>)>(&cached) {
            return Ok(pair);
        }
    }
    let result = search_web(&query, cfg).await?;
    if let Ok(json) = serde_json::to_string(&result) {
        let _ = store.put_cache(SEARCH_CACHE, &cache_key, &json);
    }
    Ok(result)
}

/// Full intel pass for a process: VirusTotal by hash + web search.
/// In local-only mode nothing leaves the machine.
pub async fn check_facts(
    facts: &Facts,
    cfg: &AppConfig,
    store: &Store,
    use_vt: bool,
    use_web: bool,
) -> IntelReport {
    let mut report = IntelReport::default();
    if cfg.general.local_only {
        report
            .notes
            .push("режим «только локально»: облако и веб-поиск выключены".into());
        return report;
    }
    if use_vt {
        if let Some(hash) = &facts.sha256 {
            let cache_key = hash.to_lowercase();
            if let Ok(Some(cached)) = store.get_cache(VT_CACHE, &cache_key, VT_TTL) {
                if let Ok(vt) = serde_json::from_str::<VtReport>(&cached) {
                    report.vt = Some(vt);
                }
            } else {
                match lookup_hash(hash).await {
                    Ok(vt) => {
                        if let Ok(json) = serde_json::to_string(&vt) {
                            let _ = store.put_cache(VT_CACHE, &cache_key, &json);
                        }
                        report.vt = Some(vt);
                    }
                    Err(e) => report.notes.push(format!("VirusTotal: {}", e)),
                }
            }
        } else {
            report
                .notes
                .push("VirusTotal: нет SHA-256 файла, проверка по хешу невозможна".into());
        }
    }
    if use_web {
        match search_process(facts, cfg, store).await {
            Ok((source, snippets)) => {
                if snippets.is_empty() {
                    report.notes.push(format!("{}: ничего не найдено", source));
                }
                report.snippets = snippets;
            }
            Err(e) => report.notes.push(format!("веб-поиск: {}", e)),
        }
    }
    report
}

/// Which intel sources are configured right now.
pub fn sources_status(cfg: &AppConfig) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "VirusTotal: {}",
        if virustotal_key().is_some() {
            if cfg.intel.virustotal { "ключ есть" } else { "ключ есть, выключен в конфиге" }
        } else {
            "нет ключа"
        }
    ));
    out.push(format!(
        "Brave: {}",
        if brave_key().is_some() { "ключ есть" } else { "нет ключа" }
    ));
    out.push(format!(
        "Tavily: {}",
        if tavily_key().is_some() {
            if cfg.intel.tavily { "ключ есть, включён" } else { "ключ есть, выключен в конфиге" }
        } else {
            "нет ключа"
        }
    ));
    out.push(format!(
        "SearXNG: {}",
        if cfg.intel.searxng && !cfg.intel.searxng_url.is_empty() {
            cfg.intel.searxng_url.clone()
        } else {
            "не настроен".into()
        }
    ));
    out
}
