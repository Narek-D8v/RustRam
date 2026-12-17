//! Verdict model and strict JSON validation.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    Safe,
    Unknown,
    Suspicious,
    Dangerous,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suggestion {
    Keep,
    Stop,
    DisableAutostart,
    Scan,
}

impl Risk {
    pub fn label(&self) -> &'static str {
        match self {
            Risk::Safe => "безопасно",
            Risk::Unknown => "неизвестно",
            Risk::Suspicious => "подозрительно",
            Risk::Dangerous => "опасно",
        }
    }
}

impl Suggestion {
    pub fn label(&self) -> &'static str {
        match self {
            Suggestion::Keep => "оставить",
            Suggestion::Stop => "остановить",
            Suggestion::DisableAutostart => "отключить автозагрузку",
            Suggestion::Scan => "проверить Microsoft Defender",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Verdict {
    pub risk: Risk,
    pub what_it_is: String,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub suggestion: Suggestion,
}

impl Verdict {
    pub fn unknown(why: &str) -> Verdict {
        Verdict {
            risk: Risk::Unknown,
            what_it_is: format!("Не удалось получить корректный вердикт: {}", why),
            app: None,
            reasons: vec![],
            suggestion: Suggestion::Keep,
        }
    }
}

/// Extract a JSON object from model text (strip code fences and extra prose).
pub fn extract_json_object(text: &str) -> Option<String> {
    let mut t = text.trim().to_string();
    if t.starts_with("```") {
        // remove first fence line and trailing fence
        if let Some(nl) = t.find('\n') {
            t = t[nl + 1..].to_string();
        }
        if let Some(end) = t.rfind("```") {
            t.truncate(end);
        }
    }
    let start = t.find('{')?;
    let end = t.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(t[start..=end].to_string())
}

/// Strict schema validation of a parsed object.
pub fn validate_verdict(v: &Verdict) -> Result<(), String> {
    if v.what_it_is.trim().is_empty() {
        return Err("пустое поле what_it_is".into());
    }
    if v.reasons.len() > 12 {
        return Err("слишком много доводов".into());
    }
    if v.reasons.iter().any(|r| r.trim().is_empty()) {
        return Err("пустой довод".into());
    }
    Ok(())
}

/// Parse and validate the model answer. Invalid format gives "Unknown" verdict.
pub fn parse_verdict(text: &str) -> Verdict {
    let json_text = match extract_json_object(text) {
        Some(j) => j,
        None => return Verdict::unknown("в ответе нет JSON-объекта"),
    };
    let parsed: Verdict = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(e) => return Verdict::unknown(&format!("ответ не соответствует схеме: {}", e)),
    };
    if let Err(e) = validate_verdict(&parsed) {
        return Verdict::unknown(&e);
    }
    parsed
}

/// Parse a batch answer: {"verdicts":[{"pid":123, ...verdict fields}]}.
/// Returns (pid, verdict) pairs; entries with invalid format are dropped.
pub fn parse_batch_verdicts(text: &str) -> Vec<(u32, Verdict)> {
    use std::collections::HashMap;
    let json_text = match extract_json_object(text) {
        Some(j) => j,
        None => return Vec::new(),
    };
    let value: serde_json::Value = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match value.get("verdicts").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return Vec::new(),
    };
    let mut out: HashMap<u32, Verdict> = HashMap::new();
    for item in arr {
        let pid = match item.get("pid").and_then(|v| v.as_u64()) {
            Some(p) => p as u32,
            None => continue,
        };
        let mut obj = item.clone();
        if let Some(map) = obj.as_object_mut() {
            map.remove("pid");
        }
        let verdict: Verdict = match serde_json::from_value(obj) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if validate_verdict(&verdict).is_ok() {
            out.insert(pid, verdict);
        }
    }
    out.into_iter().collect()
}
