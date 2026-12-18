//! AI layer: provider adapters, prompts, verdict validation, caching.

pub mod prompt;
pub mod provider;
pub mod startup;
pub mod verdict;
pub use startup::{analyze_startup, StartupOutcome, StartupVerdict};

pub use prompt::{build_batch_prompt, build_user_prompt, sanitize_facts, SYSTEM_PROMPT};
pub use verdict::{parse_verdict, Risk, Suggestion, Verdict};

use anyhow::{anyhow, Result};
use rustram_core::{AppConfig, Facts, Snippet, Store};
use std::collections::HashMap;

const CACHE_KIND: &str = "ai_verdict";
const CACHE_TTL_SECS: i64 = 30 * 24 * 3600;

#[derive(Clone, Debug)]
pub struct AnalyzeOutcome {
    pub provider: String,
    pub verdict: Verdict,
    pub cached: bool,
}

fn facts_cache_key(facts: &Facts) -> String {
    if let Some(sha) = &facts.sha256 {
        format!("sha256:{}", sha)
    } else {
        format!(
            "np:{}|{}|{}",
            facts.name,
            facts.publisher.clone().unwrap_or_default(),
            facts.exe.clone().unwrap_or_default()
        )
    }
}

fn provider_order(cfg: &AppConfig, provider_override: Option<&str>) -> Vec<String> {
    let ai = cfg.ai();
    if let Some(p) = provider_override {
        return vec![p.to_string()];
    }
    let mut order = vec![ai.default.clone()];
    for f in &ai.fallback {
        if !order.contains(f) {
            order.push(f.clone());
        }
    }
    order
}

/// Analyze one process. Tries default provider, then fallback list.
pub async fn analyze_process(
    cfg: &AppConfig,
    store: &Store,
    facts: &Facts,
    snippets: &[Snippet],
    provider_override: Option<&str>,
    use_cache: bool,
) -> Result<AnalyzeOutcome> {
    let key = facts_cache_key(facts);
    if use_cache {
        if let Ok(Some(cached)) = store.get_cache(CACHE_KIND, &key, CACHE_TTL_SECS) {
            if let Ok(verdict) = serde_json::from_str::<Verdict>(&cached) {
                return Ok(AnalyzeOutcome {
                    provider: "кэш".into(),
                    verdict,
                    cached: true,
                });
            }
        }
    }

    let ai_cfg = cfg.ai();
    let safe_facts = sanitize_facts(facts);
    let user_prompt = build_user_prompt(&safe_facts, snippets);
    let local_only = cfg.general.local_only;

    let mut errors: Vec<String> = Vec::new();
    for name in provider_order(cfg, provider_override) {
        let pcfg = match ai_cfg.providers.get(&name) {
            Some(p) => p,
            None => {
                errors.push(format!("{}: нет в конфиге", name));
                continue;
            }
        };
        if local_only && !pcfg.is_local() {
            errors.push(format!("{}: пропущен, включён режим «только локально»", name));
            continue;
        }
        let provider = match provider::build_provider(&name, &ai_cfg) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("{}", e));
                continue;
            }
        };
        match provider.complete(SYSTEM_PROMPT, &user_prompt).await {
            Ok(answer) => {
                let verdict = parse_verdict(&answer);
                if verdict.risk != Risk::Unknown {
                    let json = serde_json::to_string(&verdict).unwrap_or_default();
                    let _ = store.put_cache(CACHE_KIND, &key, &json);
                }
                return Ok(AnalyzeOutcome {
                    provider: name,
                    verdict,
                    cached: false,
                });
            }
            Err(e) => errors.push(format!("{}", e)),
        }
    }
    Err(anyhow!(
        "ни один провайдер не ответил: {}",
        errors.join("; ")
    ))
}

/// Analyze a batch of unknown processes in one request (fewer API calls).
/// Returns a map pid -> verdict. On parse failure the map is empty and the
/// caller falls back to single requests.
pub async fn analyze_batch(
    cfg: &AppConfig,
    facts_list: &[Facts],
    provider_override: Option<&str>,
) -> HashMap<u32, Verdict> {
    let mut out = HashMap::new();
    if facts_list.is_empty() {
        return out;
    }
    let ai_cfg = cfg.ai();
    let local_only = cfg.general.local_only;
    let prompt = build_batch_prompt(facts_list);
    for name in provider_order(cfg, provider_override) {
        let pcfg = match ai_cfg.providers.get(&name) {
            Some(p) => p,
            None => continue,
        };
        if local_only && !pcfg.is_local() {
            continue;
        }
        let provider = match provider::build_provider(&name, &ai_cfg) {
            Ok(p) => p,
            Err(_) => continue,
        };
        match provider.complete(prompt::BATCH_SYSTEM_PROMPT, &prompt).await {
            Ok(answer) => {
                let parsed = verdict::parse_batch_verdicts(&answer);
                if !parsed.is_empty() {
                    for (pid, v) in parsed {
                        out.insert(pid, v);
                    }
                    return out;
                }
            }
            Err(_) => continue,
        }
    }
    out
}

/// Build the exact text that will be sent to a cloud provider (for the
/// "show the user what leaves the machine" requirement).
pub fn preview_payload(facts: &Facts, snippets: &[Snippet]) -> String {
    let safe = sanitize_facts(facts);
    build_user_prompt(&safe, snippets)
}
