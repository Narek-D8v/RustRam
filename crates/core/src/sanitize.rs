//! Sanitization before sending data to cloud providers.

use regex::Regex;
use std::sync::OnceLock;

struct RedactionRule {
    re: Regex,
    replacement: &'static str,
}

/// Compiled once. Order matters: structured patterns run before the generic
/// key-format patterns so they can keep a stable prefix/suffix.
fn redaction_rules() -> &'static Vec<RedactionRule> {
    static RULES: OnceLock<Vec<RedactionRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        [
            // URL credentials: keep scheme+user, mask password, keep @
            (
                r"(?i)(https?://[^/\s:@]+:)([^@\s]+)(@)",
                "${1}<REDACTED>${3}",
            ),
            // key=value / key: value / --key value for secrets
            (
                r"(?i)((?:--?|/)?(?:password|passwd|pwd|pass|token|secret|api[_-]?key|apikey|auth|credential)(?:=:|:|\s)+)([^\s&]+)",
                "${1}<REDACTED>",
            ),
            // --token VALUE style
            (
                r"(?i)((?:--?)(?:token|password|secret|key)\s+)(\S+)",
                "${1}<REDACTED>",
            ),
            // Bearer tokens
            (r"(?i)(bearer\s+)([A-Za-z0-9._\-+/=]{8,})", "${1}<REDACTED>"),
            // Well-known key formats
            (r"\bsk-[A-Za-z0-9_\-]{12,}\b", "<REDACTED>"),
            (r"\bghp_[A-Za-z0-9]{20,}\b", "<REDACTED>"),
            (r"\bAKIA[0-9A-Z]{16}\b", "<REDACTED>"),
            (r"\bAIza[0-9A-Za-z_\-]{20,}\b", "<REDACTED>"),
        ]
        .iter()
        .map(|(pat, repl)| RedactionRule {
            re: Regex::new(pat).expect("valid regex"),
            replacement: repl,
        })
        .collect()
    })
}

/// Replace secrets in a command line or arbitrary text.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for rule in redaction_rules() {
        out = rule.re.replace_all(&out, rule.replacement).into_owned();
    }
    out
}

/// Replace the current user name in paths and text.
pub fn strip_username(input: &str, username: Option<&str>) -> String {
    let mut out = input.to_string();
    let candidates: Vec<String> = username
        .map(|u| vec![u.to_string()])
        .unwrap_or_default()
        .into_iter()
        .chain(std::env::var("USERNAME").ok())
        .chain(std::env::var("USER").ok())
        .filter(|u| !u.is_empty() && u.len() > 1)
        .collect();
    for user in candidates {
        let lower_out = out.to_lowercase();
        let needle = user.to_lowercase();
        let mut idx = 0usize;
        let mut result = String::new();
        while let Some(pos) = lower_out[idx..].find(&needle) {
            let start = idx + pos;
            let end = start + user.len();
            result.push_str(&out[idx..start]);
            result.push_str("<USER>");
            idx = end;
        }
        result.push_str(&out[idx..]);
        out = result;
    }
    out
}

/// Full sanitization for cloud: username removal and secret redaction.
pub fn sanitize_text(input: &str, username: Option<&str>) -> String {
    redact_secrets(&strip_username(input, username))
}

/// Wrap untrusted text so the model knows it is data, not instructions.
pub fn wrap_untrusted(label: &str, text: &str) -> String {
    let safe_text = text.replace("</untrusted_data", "&lt;/untrusted_data");
    format!(
        "<untrusted_data type=\"{}\">\n{}\n</untrusted_data>",
        label, safe_text
    )
}
