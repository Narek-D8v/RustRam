//! SSD scanner, cleanup categories, snapshots and duplicate search.
//! Links and junctions are never followed and never deleted.

pub mod clean;
pub mod dupes;
pub(crate) mod recycle;
pub mod scan;

pub use clean::{apply_clean, plan_clean, CleanItem, CleanOutcome};
pub use dupes::{delete_duplicates, find_duplicates, DuplicateGroup};
pub use scan::{
    category_totals, format_categories, scan_root, walk_files, FileEntry, ScanSummary, TopEntry,
};

use rustram_core::rules::{CleanupLevel, CleanupRule, Rules};
use rustram_core::Store;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Canonicalize a path and strip the Windows verbatim prefix (\\?\).
pub fn normalize_root(path: &Path) -> PathBuf {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let s = canon.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    PathBuf::from(stripped)
}

/// Expand %VAR% placeholders in a pattern.
pub fn expand_pattern(pattern: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|c| *c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if let Ok(val) = std::env::var(&name) {
                    out.push_str(&val);
                    i = i + 1 + end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn normalize(p: &str) -> String {
    p.replace('\\', "/").to_lowercase()
}

/// Compile a glob pattern (after env expansion) into an anchored regex.
pub fn glob_to_regex(pattern: &str) -> regex::Regex {
    let expanded = expand_pattern(pattern);
    let norm = expanded.replace('\\', "/");
    let chars: Vec<char> = norm.chars().collect();
    let mut re = String::from("(?i)^");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                // **
                i += 2;
                if i < chars.len() && chars[i] == '/' {
                    re.push_str("(?:.*/)?");
                    i += 1;
                } else {
                    re.push_str(".*");
                }
                continue;
            }
            re.push_str("[^/]*");
        } else if c == '?' {
            re.push_str("[^/]");
        } else if c == '/' || c == '\\' {
            re.push_str("[/\\\\]");
        } else {
            re.push_str(&regex::escape(&c.to_string()));
        }
        i += 1;
    }
    re.push('$');
    regex::Regex::new(&re).unwrap_or_else(|_| regex::Regex::new("$^").unwrap())
}

/// Forbidden roots that the scanner must not descend into when scanning a whole drive.
pub fn is_scan_skip_dir(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    matches!(
        name.as_str(),
        "system volume information" | "$recycle.bin" | "config.msi" | "$windows.~bt" | "$windows.~ws"
    )
}

// ----- snapshots -----

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GrowthRow {
    pub path: String,
    pub old_size: u64,
    pub new_size: u64,
    pub delta: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SnapshotDiff {
    pub root: String,
    pub old_taken_at: i64,
    pub new_taken_at: i64,
    pub old_total: u64,
    pub new_total: u64,
    pub rows: Vec<GrowthRow>,
}

pub fn save_snapshot(store: &Store, summary: &ScanSummary) -> anyhow::Result<i64> {
    let rows: Vec<(String, u64, u64)> = summary
        .top
        .iter()
        .map(|t| (t.path.clone(), t.size, t.files))
        .collect();
    store.save_disk_snapshot(&summary.root, &rows, summary.total_size, summary.total_files)
}

pub fn diff_snapshots(store: &Store, root: &str) -> anyhow::Result<Option<SnapshotDiff>> {
    let metas = store.snapshots_for_root(root, 2)?;
    if metas.len() < 2 {
        return Ok(None);
    }
    let new = &metas[0];
    let old = &metas[1];
    let old_rows: std::collections::HashMap<String, u64> = store
        .snapshot_rows(old.id)?
        .into_iter()
        .map(|(p, s, _)| (p, s))
        .collect();
    let new_rows: std::collections::HashMap<String, u64> = store
        .snapshot_rows(new.id)?
        .into_iter()
        .map(|(p, s, _)| (p, s))
        .collect();
    let mut keys: Vec<String> = old_rows
        .keys()
        .chain(new_rows.keys())
        .cloned()
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    keys.sort();
    let mut rows: Vec<GrowthRow> = keys
        .into_iter()
        .map(|path| {
            let old_size = *old_rows.get(&path).unwrap_or(&0);
            let new_size = *new_rows.get(&path).unwrap_or(&0);
            // Saturating signed difference avoids u64 -> i64 overflow on
            // very large snapshot rows.
            let delta = if new_size >= old_size {
                i64::try_from(new_size - old_size).unwrap_or(i64::MAX)
            } else {
                -i64::try_from(old_size - new_size).unwrap_or(i64::MAX)
            };
            GrowthRow {
                path,
                old_size,
                new_size,
                delta,
            }
        })
        .filter(|r| r.delta != 0)
        .collect();
    rows.sort_by(|a, b| b.delta.cmp(&a.delta));
    Ok(Some(SnapshotDiff {
        root: root.to_string(),
        old_taken_at: old.taken_at,
        new_taken_at: new.taken_at,
        old_total: old.total_size,
        new_total: new.total_size,
        rows,
    }))
}

/// Convenience: load rules once and classify a path.
pub fn classify_path<'a>(rules: &'a Rules, path: &Path) -> Option<&'a CleanupRule> {
    static COMPILED: OnceLock<Vec<(String, regex::Regex)>> = OnceLock::new();
    let _ = COMPILED; // classification without cache is fine for now
    let norm = normalize(&path.to_string_lossy());
    let expanded_norm = normalize(&expand_pattern(&path.to_string_lossy()));
    let _ = expanded_norm;
    rules.cleanup.iter().find(|r| {
        if r.level == CleanupLevel::Forbidden {
            return false;
        }
        let re = glob_to_regex(&r.pattern);
        re.is_match(&norm)
    })
}

/// Build the list of forbidden cleanup rules (used for documentation/output).
pub fn forbidden_rules(rules: &Rules) -> Vec<&CleanupRule> {
    rules
        .cleanup
        .iter()
        .filter(|r| r.level == CleanupLevel::Forbidden)
        .collect()
}

/// Size of a file or directory (without following links), capped by `max_entries`.
pub fn path_size(path: &Path, max_entries: u64) -> (u64, u64) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if meta.file_type().is_file() {
        return (meta.len(), 1);
    }
    if meta.file_type().is_symlink() {
        return (0, 0);
    }
    let mut size = 0u64;
    let mut files = 0u64;
    walk_files(path, &mut |_p, len| {
        if files < max_entries {
            size += len;
            files += 1;
        }
    });
    (size, files)
}

/// Static (non-glob) base directory of a pattern.
pub fn pattern_base(pattern: &str) -> Option<PathBuf> {
    let expanded = expand_pattern(pattern);
    let norm = expanded.replace('\\', "/");
    if let Some(pos) = norm.find('*') {
        let prefix = &norm[..pos];
        let cut = prefix.rfind('/').map(|i| &prefix[..i]).unwrap_or(prefix);
        if cut.is_empty() {
            None
        } else {
            Some(PathBuf::from(cut))
        }
    } else {
        Some(PathBuf::from(expanded))
    }
}

/// Pattern starts with a wildcard segment (`**/target/**`): needs a search root.
pub fn pattern_is_global(pattern: &str) -> bool {
    let norm = expand_pattern(pattern);
    norm.starts_with('*') || norm.starts_with('?')
}
