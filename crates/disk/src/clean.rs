//! Cleanup planning and preview. Deleting user files always goes to the
//! recycle bin; tool-level items are returned as commands for the helper.

use crate::scan::{is_link_or_reparse, walk_files};
use crate::{glob_to_regex, path_size, pattern_base, pattern_is_global};
use jwalk::WalkDir;
use rustram_core::protect::{check_deletable, is_forbidden_path};
use rustram_core::rules::{CleanupLevel, CleanupRule, Rules};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CleanItem {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub rule_id: String,
    pub level: CleanupLevel,
    pub description: String,
    pub cost: Option<String>,
    pub tool: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CleanOutcome {
    pub dry_run: bool,
    pub removed: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub tool_commands: Vec<(String, String)>,
    pub freed_bytes: u64,
    pub skipped_forbidden: Vec<String>,
}

fn item_size(path: &Path) -> (u64, bool) {
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_file() {
                (m.len(), false)
            } else if m.file_type().is_symlink() {
                (0, true)
            } else {
                let (size, _) = path_size(path, u64::MAX);
                (size, true)
            }
        }
        Err(_) => (0, false),
    }
}

fn is_under(child: &Path, parent: &Path) -> bool {
    let c = child.to_string_lossy().to_lowercase().replace('/', "\\");
    let p = parent.to_string_lossy().to_lowercase().replace('/', "\\");
    c.starts_with(&format!("{}\\", p.trim_end_matches('\\')))
}

/// Expand matches of a glob rule under a base directory, without following links.
fn expand_rule_matches(rule: &CleanupRule, base: &Path, max_items: usize) -> Vec<PathBuf> {
    let re = glob_to_regex(&rule.pattern);
    // For patterns like `**/target/**` also match the directory itself
    // (`**/target`) so cleanup offers the whole folder, not only its children.
    let dir_re: Option<regex::Regex> = if rule.pattern.starts_with("**/")
        && rule.pattern.ends_with("/**")
        && !rule.pattern[3..rule.pattern.len() - 3].contains(['*', '?'])
    {
        let inner = &rule.pattern[..rule.pattern.len() - 3];
        Some(glob_to_regex(inner))
    } else {
        None
    };
    let mut matches: Vec<PathBuf> = Vec::new();
    if !rule.pattern.contains('*') && !rule.pattern.contains('?') {
        let p = PathBuf::from(crate::expand_pattern(&rule.pattern));
        if p.exists() {
            matches.push(p);
        }
        return matches;
    }
    if !base.exists() {
        return matches;
    }
    let walker = WalkDir::new(base)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|res| match res {
                Ok(e) => !is_link_or_reparse(e),
                Err(_) => false,
            });
        });
    for entry in walker.into_iter().flatten() {
        if entry.depth() == 0 || is_link_or_reparse(&entry) {
            continue;
        }
        let path = entry.path();
        let norm = path.to_string_lossy().replace('\\', "/");
        let matched = re.is_match(&norm) || dir_re.as_ref().map(|d| d.is_match(&norm)).unwrap_or(false);
        if matched {
            // For `dir/**` rules we want the matched directory, not every file inside.
            let is_file = entry.file_type().is_file();
            let rule_targets_files = !rule.pattern.ends_with("/**") && !rule.pattern.ends_with("\\**");
            if is_file || rule_targets_files {
                matches.push(path);
            } else {
                matches.push(path);
            }
            if matches.len() >= max_items * 4 {
                break;
            }
        }
    }
    matches
}

/// Build a cleanup plan for one level. Global patterns (`**/target/**`) are
/// searched under `search_root` when given.
pub fn plan_clean(
    rules: &Rules,
    level: CleanupLevel,
    search_root: Option<&Path>,
    max_items: usize,
) -> Vec<CleanItem> {
    let mut items: Vec<CleanItem> = Vec::new();
    for rule in rules.cleanup.iter().filter(|r| r.level == level) {
        let base = if pattern_is_global(&rule.pattern) {
            match search_root {
                Some(r) => Some(r.to_path_buf()),
                None => continue,
            }
        } else {
            pattern_base(&rule.pattern)
        };
        let base = match base {
            Some(b) => b,
            None => continue,
        };
        let mut matches = expand_rule_matches(rule, &base, max_items);
        // Remove children of already matched directories.
        matches.sort_by_key(|p| p.components().count());
        let mut kept: Vec<PathBuf> = Vec::new();
        for m in matches {
            if is_forbidden_path(&m) {
                continue;
            }
            if kept.iter().any(|k| is_under(&m, k)) {
                continue;
            }
            kept.push(m);
            if kept.len() >= max_items {
                break;
            }
        }
        for path in kept {
            let is_dir = path.is_dir();
            let size = if rule.level == CleanupLevel::Tool && is_dir {
                // Do not walk WinSxS or Windows.old just to show a number.
                0
            } else {
                item_size(&path).0
            };
            items.push(CleanItem {
                path: path.to_string_lossy().to_string(),
                size,
                is_dir,
                rule_id: rule.id.clone(),
                level: rule.level.clone(),
                description: rule.description.clone(),
                cost: rule.cost.clone(),
                tool: rule.tool.clone(),
            });
        }
    }
    items.sort_by(|a, b| b.size.cmp(&a.size));
    items
}

/// Apply a cleanup plan. `dry_run` only reports what would happen.
pub fn apply_clean(items: &[CleanItem], dry_run: bool) -> CleanOutcome {
    let mut out = CleanOutcome {
        dry_run,
        ..Default::default()
    };
    for item in items {
        if item.level == CleanupLevel::Tool {
            if let Some(tool) = &item.tool {
                out.tool_commands
                    .push((format!("{} ({})", item.path, item.description), tool.clone()));
            }
            continue;
        }
        if item.level == CleanupLevel::User || item.level == CleanupLevel::Forbidden {
            continue;
        }
        let path = Path::new(&item.path);
        if let Err(reason) = check_deletable(path) {
            if is_forbidden_path(path) {
                out.skipped_forbidden.push(item.path.clone());
            } else {
                out.failed.push((item.path.clone(), reason));
            }
            continue;
        }
        if !path.exists() && std::fs::symlink_metadata(path).is_err() {
            continue;
        }
        if dry_run {
            out.removed.push(item.path.clone());
            out.freed_bytes += item.size;
            continue;
        }
        match crate::recycle::recycle(path) {
            Ok(()) => {
                out.removed.push(item.path.clone());
                out.freed_bytes += item.size;
            }
            Err(reason) => out.failed.push((item.path.clone(), reason)),
        }
    }
    out
}

/// List large files (decision belongs to the user).
pub fn find_large_files(root: &Path, min_size: u64, max_items: usize) -> Vec<(PathBuf, u64)> {
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    walk_files(root, &mut |path, size| {
        if size >= min_size {
            files.push((path.to_path_buf(), size));
        }
    });
    files.sort_by(|a, b| b.1.cmp(&a.1));
    files.truncate(max_items);
    files
}
