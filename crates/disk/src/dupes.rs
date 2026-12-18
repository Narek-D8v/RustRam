//! Duplicate search in three steps: same size, hash of the first 64 KB, full hash.

use crate::scan::walk_files;
use rustram_core::protect::check_deletable;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const PREFIX_BYTES: u64 = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DuplicateGroup {
    pub size: u64,
    pub hash: String,
    pub files: Vec<String>,
}

fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let d = hasher.finalize();
    Some(d.iter().map(|b| format!("{:02x}", b)).collect())
}

fn sha256_prefix(path: &Path, len: u64) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut remaining = len;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let d = hasher.finalize();
    Some(d.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Find duplicate files under root. Only files >= `min_size` bytes.
pub fn find_duplicates(root: &Path, min_size: u64) -> Vec<DuplicateGroup> {
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    walk_files(root, &mut |path, size| {
        if size >= min_size {
            by_size.entry(size).or_default().push(path.to_path_buf());
        }
    });

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (size, files) in by_size {
        if files.len() < 2 {
            continue;
        }
        // Step 2: hash of the first 64 KB.
        let mut by_prefix: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for f in files {
            if let Some(h) = sha256_prefix(&f, PREFIX_BYTES.min(size)) {
                by_prefix.entry(h).or_default().push(f);
            }
        }
        for candidates in by_prefix.into_values() {
            if candidates.len() < 2 {
                continue;
            }
            // Step 3: full hash.
            let mut by_full: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for f in candidates {
                if let Some(h) = sha256_file(&f) {
                    by_full.entry(h).or_default().push(f);
                }
            }
            for (hash, dup_files) in by_full {
                if dup_files.len() >= 2 {
                    let mut list: Vec<String> = dup_files
                        .into_iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect();
                    list.sort();
                    groups.push(DuplicateGroup {
                        size,
                        hash,
                        files: list,
                    });
                }
            }
        }
    }
    groups.sort_by(|a, b| (b.size * (b.files.len() as u64 - 1)).cmp(&(a.size * (a.files.len() as u64 - 1))));
    groups
}

/// Delete duplicates, keeping the first file in each group. Always reversible:
/// files go to the recycle bin. Returns (deleted, failed) lists.
pub fn delete_duplicates(groups: &[DuplicateGroup], dry_run: bool) -> (Vec<String>, Vec<(String, String)>) {
    let mut deleted = Vec::new();
    let mut failed = Vec::new();
    for g in groups {
        for extra in g.files.iter().skip(1) {
            let path = Path::new(extra);
            if let Err(reason) = check_deletable(path) {
                failed.push((extra.clone(), reason));
                continue;
            }
            if dry_run {
                deleted.push(extra.clone());
                continue;
            }
            match crate::recycle::recycle(path) {
                Ok(()) => deleted.push(extra.clone()),
                Err(reason) => failed.push((extra.clone(), reason)),
            }
        }
    }
    (deleted, failed)
}
