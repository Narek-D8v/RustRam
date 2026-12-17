use crate::{expand_pattern, glob_to_regex, is_scan_skip_dir};
use jwalk::WalkDir;
use rustram_core::rules::{CleanupLevel, CleanupRule, Rules};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TopEntry {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub files: u64,
    pub is_dir: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CategoryTotal {
    pub rule_id: String,
    pub level: CleanupLevel,
    pub description: String,
    pub size: u64,
    pub files: u64,
    pub tool: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanSummary {
    pub root: String,
    pub total_size: u64,
    pub total_files: u64,
    pub top: Vec<TopEntry>,
    pub largest: Vec<FileEntry>,
    pub categories: Vec<CategoryTotal>,
}

pub fn is_link_or_reparse<C: jwalk::ClientState>(entry: &jwalk::DirEntry<C>) -> bool {
    if entry.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(meta) = entry.metadata() {
            if meta.file_attributes() & 0x400 != 0 {
                return true;
            }
        }
    }
    false
}

/// Walk all regular files under root. Links and junctions are skipped.
pub fn walk_files(root: &Path, f: &mut impl FnMut(&Path, u64)) {
    let walker = WalkDir::new(root)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|res| match res {
                Ok(e) => !is_link_or_reparse(e) && !is_scan_skip_dir(&e.path()),
                Err(_) => false,
            });
        });
    for entry in walker.into_iter().flatten() {
        if entry.depth() == 0 || is_link_or_reparse(&entry) {
            continue;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                f(&entry.path(), meta.len());
            }
        }
    }
}

struct RuleMatcher {
    compiled: Vec<(usize, regex::Regex)>,
}

impl RuleMatcher {
    fn new(rules: &Rules) -> Self {
        let compiled = rules
            .cleanup
            .iter()
            .enumerate()
            .filter(|(_, r)| r.level != CleanupLevel::Forbidden)
            .map(|(i, r)| (i, glob_to_regex(&r.pattern)))
            .collect();
        RuleMatcher { compiled }
    }

    fn classify(&self, rules: &Rules, normalized: &str) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (idx, re) in &self.compiled {
            if re.is_match(normalized) {
                // Prefer the first matching rule (rules file order defines priority).
                match best {
                    None => best = Some(*idx),
                    Some(prev) => {
                        // More specific (longer pattern) wins.
                        if rules.cleanup[*idx].pattern.len() > rules.cleanup[prev].pattern.len() {
                            best = Some(*idx);
                        }
                    }
                }
            }
        }
        best
    }
}

fn normalize(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// Scan a root folder: total size, top-level entries, largest files, categories.
pub fn scan_root(root: &Path, rules: &Rules) -> anyhow::Result<ScanSummary> {
    let root = crate::normalize_root(root);
    if !root.exists() {
        anyhow::bail!("путь не найден: {}", root.display());
    }
    let matcher = RuleMatcher::new(rules);
    let mut total_size = 0u64;
    let mut total_files = 0u64;
    let mut top_map: HashMap<String, TopEntry> = HashMap::new();
    let mut largest: Vec<FileEntry> = Vec::new();
    let mut cat_map: HashMap<usize, (u64, u64)> = HashMap::new();

    // If root itself is a file, handle separately.
    if root.is_file() {
        let size = std::fs::metadata(&root)?.len();
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        return Ok(ScanSummary {
            root: root.to_string_lossy().to_string(),
            total_size: size,
            total_files: 1,
            top: vec![TopEntry {
                path: root.to_string_lossy().to_string(),
                name: name.clone(),
                size,
                files: 1,
                is_dir: false,
            }],
            largest: vec![FileEntry {
                path: root.to_string_lossy().to_string(),
                size,
            }],
            categories: Vec::new(),
        });
    }

    let walker = WalkDir::new(&root)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|res| match res {
                Ok(e) => !is_link_or_reparse(e) && !is_scan_skip_dir(&e.path()),
                Err(_) => false,
            });
        });

    for entry in walker.into_iter().flatten() {
        if entry.depth() == 0 || is_link_or_reparse(&entry) {
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let size = meta.len();
        let path = entry.path();
        total_size += size;
        total_files += 1;

        // Top-level bucket.
        if let Ok(rel) = path.strip_prefix(&root) {
            let mut comps = rel.components();
            if let Some(first) = comps.next() {
                let key = first.as_os_str().to_string_lossy().to_string();
                let is_dir = comps.next().is_some();
                let entry_path = root.join(&key);
                let e = top_map.entry(key.clone()).or_insert_with(|| TopEntry {
                    path: entry_path.to_string_lossy().to_string(),
                    name: key.clone(),
                    size: 0,
                    files: 0,
                    is_dir,
                });
                e.size += size;
                e.files += 1;
                e.is_dir = e.is_dir || is_dir;
            }
        }

        // Largest files (keep top 20).
        largest.push(FileEntry {
            path: path.to_string_lossy().to_string(),
            size,
        });
        if largest.len() > 2000 {
            largest.sort_by(|a, b| b.size.cmp(&a.size));
            largest.truncate(20);
        }

        // Categories.
        let norm = normalize(&path);
        if let Some(idx) = matcher.classify(rules, &norm) {
            let e = cat_map.entry(idx).or_insert((0, 0));
            e.0 += size;
            e.1 += 1;
        }
    }

    largest.sort_by(|a, b| b.size.cmp(&a.size));
    largest.truncate(20);

    let mut top: Vec<TopEntry> = top_map.into_values().collect();
    top.sort_by(|a, b| b.size.cmp(&a.size));

    let mut categories: Vec<CategoryTotal> = cat_map
        .into_iter()
        .map(|(idx, (size, files))| {
            let rule = &rules.cleanup[idx];
            CategoryTotal {
                rule_id: rule.id.clone(),
                level: rule.level.clone(),
                description: rule.description.clone(),
                size,
                files,
                tool: rule.tool.clone(),
            }
        })
        .collect();
    categories.sort_by(|a, b| b.size.cmp(&a.size));

    Ok(ScanSummary {
        root: root.to_string_lossy().to_string(),
        total_size,
        total_files,
        top,
        largest,
        categories,
    })
}

/// Aggregate category totals for a scan (already computed in ScanSummary).
pub fn category_totals(summary: &ScanSummary) -> &[CategoryTotal] {
    &summary.categories
}

pub fn format_categories(summary: &ScanSummary) -> Vec<String> {
    summary
        .categories
        .iter()
        .map(|c| {
            format!(
                "  [{:22}] {:>10}  {:>7} файлов  {}  ({})",
                c.level.label(),
                rustram_core::fmt_bytes(c.size),
                c.files,
                c.rule_id,
                c.description
            )
        })
        .collect()
}

/// Ensure an expanded pattern does not contain unresolved variables.
pub fn has_unresolved_env(pattern: &str) -> bool {
    expand_pattern(pattern).contains('%')
}

/// Helper used by plan_clean for full-path matching.
pub fn path_matches_rule(rule: &CleanupRule, path: &Path) -> bool {
    glob_to_regex(&rule.pattern).is_match(&normalize(path))
}
