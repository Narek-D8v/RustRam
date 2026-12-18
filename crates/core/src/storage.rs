//! SQLite storage: history, caches, snapshots, leak samples, action journal.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub struct Store {
    pub conn: Connection,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileCacheRow {
    pub path: String,
    pub size: u64,
    pub mtime: u64,
    pub sha256: Option<String>,
    pub signed: bool,
    pub valid: bool,
    pub signer: Option<String>,
    pub publisher: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SnapshotMeta {
    pub id: i64,
    pub root: String,
    pub taken_at: i64,
    pub total_size: u64,
    pub total_files: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MemorySnapshotMeta {
    pub id: i64,
    pub ts: i64,
    pub total_physical: u64,
    pub used_physical: u64,
    pub available_physical: u64,
    pub cached: u64,
    pub commit_total: u64,
    pub commit_limit: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MemorySnapshotRow {
    pub pid: u32,
    pub name: String,
    pub private_bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ActionLogRow {
    pub id: i64,
    pub ts: i64,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub prev_state: Option<String>,
    pub ok: bool,
    pub undone: bool,
}

impl Store {
    pub fn open_default() -> Result<Store> {
        let path = if let Ok(p) = std::env::var("RUSTRAM_DB") {
            PathBuf::from(p)
        } else {
            let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
            PathBuf::from(base).join("RustRam").join("rustram.db")
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        Self::open(&path)
    }

    pub fn open(path: &std::path::Path) -> Result<Store> {
        let conn = Connection::open(path)
            .with_context(|| format!("не удалось открыть базу {}", path.display()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS cache (
                kind TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (kind, key)
            );
            CREATE TABLE IF NOT EXISTS file_cache (
                path TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                mtime INTEGER NOT NULL,
                sha256 TEXT,
                signed INTEGER NOT NULL,
                valid INTEGER NOT NULL,
                signer TEXT,
                publisher TEXT
            );
            CREATE TABLE IF NOT EXISTS process_history (
                ts INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                name TEXT NOT NULL,
                exe TEXT,
                private_bytes INTEGER NOT NULL,
                working_set INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS disk_snapshot_meta (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root TEXT NOT NULL,
                taken_at INTEGER NOT NULL,
                total_size INTEGER NOT NULL,
                total_files INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS disk_snapshot_rows (
                snapshot_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                files INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS memory_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                total_physical INTEGER NOT NULL,
                used_physical INTEGER NOT NULL,
                available_physical INTEGER NOT NULL,
                cached INTEGER NOT NULL,
                commit_total INTEGER NOT NULL,
                commit_limit INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS memory_snapshot_rows (
                snapshot_id INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                name TEXT NOT NULL,
                private_bytes INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS startup_profile_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile TEXT NOT NULL,
                ts INTEGER NOT NULL,
                log_ids TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS leak_samples (
                ts INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                name TEXT NOT NULL,
                private_bytes INTEGER NOT NULL,
                working_set INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS actions_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                detail TEXT NOT NULL,
                prev_state TEXT,
                ok INTEGER NOT NULL,
                undone INTEGER NOT NULL DEFAULT 0
            );
            "#,
        )?;
        Ok(Store { conn })
    }

    pub fn get_cache(&self, kind: &str, key: &str, ttl_secs: i64) -> Result<Option<String>> {
        let now = crate::now_ts();
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT value, created_at FROM cache WHERE kind = ?1 AND key = ?2",
                params![kind, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((value, created)) if ttl_secs <= 0 || now - created <= ttl_secs => Ok(Some(value)),
            _ => Ok(None),
        }
    }

    pub fn put_cache(&self, kind: &str, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO cache (kind, key, value, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(kind, key) DO UPDATE SET value = excluded.value, created_at = excluded.created_at",
            params![kind, key, value, crate::now_ts()],
        )?;
        Ok(())
    }

    pub fn get_file_cache(&self, path: &str, size: u64, mtime: u64) -> Result<Option<FileCacheRow>> {
        let row: Option<FileCacheRow> = self
            .conn
            .query_row(
                "SELECT path, size, mtime, sha256, signed, valid, signer, publisher FROM file_cache WHERE path = ?1",
                params![path],
                |r| {
                    Ok(FileCacheRow {
                        path: r.get(0)?,
                        size: r.get::<_, i64>(1)? as u64,
                        mtime: r.get::<_, i64>(2)? as u64,
                        sha256: r.get(3)?,
                        signed: r.get::<_, i64>(4)? != 0,
                        valid: r.get::<_, i64>(5)? != 0,
                        signer: r.get(6)?,
                        publisher: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row.filter(|c| c.size == size && c.mtime == mtime))
    }

    pub fn put_file_cache(&self, row: &FileCacheRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO file_cache (path, size, mtime, sha256, signed, valid, signer, publisher)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(path) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,
                sha256 = excluded.sha256, signed = excluded.signed, valid = excluded.valid,
                signer = excluded.signer, publisher = excluded.publisher",
            params![
                row.path,
                row.size as i64,
                row.mtime as i64,
                row.sha256,
                row.signed as i64,
                row.valid as i64,
                row.signer,
                row.publisher
            ],
        )?;
        Ok(())
    }

    // ----- disk snapshots -----

    pub fn save_disk_snapshot(
        &self,
        root: &str,
        rows: &[(String, u64, u64)],
        total_size: u64,
        total_files: u64,
    ) -> Result<i64> {
        let ts = crate::now_ts();
        self.conn.execute(
            "INSERT INTO disk_snapshot_meta (root, taken_at, total_size, total_files) VALUES (?1, ?2, ?3, ?4)",
            params![root, ts, total_size as i64, total_files as i64],
        )?;
        let id = self.conn.last_insert_rowid();
        let mut stmt = self.conn.prepare(
            "INSERT INTO disk_snapshot_rows (snapshot_id, path, size, files) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (path, size, files) in rows {
            stmt.execute(params![id, path, *size as i64, *files as i64])?;
        }
        Ok(id)
    }

    pub fn snapshots_for_root(&self, root: &str, limit: usize) -> Result<Vec<SnapshotMeta>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, root, taken_at, total_size, total_files FROM disk_snapshot_meta
             WHERE root = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![root, limit as i64], |r| {
                Ok(SnapshotMeta {
                    id: r.get(0)?,
                    root: r.get(1)?,
                    taken_at: r.get::<_, i64>(2)?,
                    total_size: r.get::<_, i64>(3)? as u64,
                    total_files: r.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn snapshot_rows(&self, snapshot_id: i64) -> Result<Vec<(String, u64, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, size, files FROM disk_snapshot_rows WHERE snapshot_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![snapshot_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn distinct_snapshot_roots(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT root FROM disk_snapshot_meta ORDER BY root")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ----- leak samples -----

    pub fn insert_leak_sample(
        &self,
        ts: i64,
        pid: u32,
        name: &str,
        private_bytes: u64,
        working_set: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO leak_samples (ts, pid, name, private_bytes, working_set) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ts, pid, name, private_bytes as i64, working_set as i64],
        )?;
        Ok(())
    }

    pub fn leak_samples_since(&self, since_ts: i64) -> Result<Vec<(i64, u32, String, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT ts, pid, name, private_bytes FROM leak_samples WHERE ts >= ?1 ORDER BY pid, ts",
        )?;
        let rows = stmt
            .query_map(params![since_ts], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as u32,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? as u64,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn prune_leak_samples(&self, before_ts: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM leak_samples WHERE ts < ?1", params![before_ts])?;
        Ok(())
    }

    // ----- memory snapshots (before/after comparison) -----

    pub fn save_memory_snapshot(
        &self,
        meta: &MemorySnapshotMeta,
        rows: &[MemorySnapshotRow],
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO memory_snapshots (ts, total_physical, used_physical, available_physical, cached, commit_total, commit_limit)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                meta.ts,
                meta.total_physical as i64,
                meta.used_physical as i64,
                meta.available_physical as i64,
                meta.cached as i64,
                meta.commit_total as i64,
                meta.commit_limit as i64
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        let mut stmt = self.conn.prepare(
            "INSERT INTO memory_snapshot_rows (snapshot_id, pid, name, private_bytes) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for r in rows {
            stmt.execute(params![id, r.pid, r.name, r.private_bytes as i64])?;
        }
        // Keep only the last 30 snapshots.
        self.conn.execute(
            "DELETE FROM memory_snapshot_rows WHERE snapshot_id NOT IN
                (SELECT id FROM memory_snapshots ORDER BY id DESC LIMIT 30)",
            [],
        )?;
        self.conn.execute(
            "DELETE FROM memory_snapshots WHERE id NOT IN
                (SELECT id FROM memory_snapshots ORDER BY id DESC LIMIT 30)",
            [],
        )?;
        Ok(id)
    }

    pub fn latest_memory_snapshot(&self) -> Result<Option<(MemorySnapshotMeta, Vec<MemorySnapshotRow>)>> {
        let meta: Option<MemorySnapshotMeta> = self
            .conn
            .query_row(
                "SELECT id, ts, total_physical, used_physical, available_physical, cached, commit_total, commit_limit
                 FROM memory_snapshots ORDER BY id DESC LIMIT 1",
                [],
                |r| {
                    Ok(MemorySnapshotMeta {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        total_physical: r.get::<_, i64>(2)? as u64,
                        used_physical: r.get::<_, i64>(3)? as u64,
                        available_physical: r.get::<_, i64>(4)? as u64,
                        cached: r.get::<_, i64>(5)? as u64,
                        commit_total: r.get::<_, i64>(6)? as u64,
                        commit_limit: r.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .optional()?;
        let Some(meta) = meta else {
            return Ok(None);
        };
        let mut stmt = self.conn.prepare(
            "SELECT pid, name, private_bytes FROM memory_snapshot_rows WHERE snapshot_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![meta.id], |r| {
                Ok(MemorySnapshotRow {
                    pid: r.get::<_, i64>(0)? as u32,
                    name: r.get(1)?,
                    private_bytes: r.get::<_, i64>(2)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(Some((meta, rows)))
    }

    // ----- startup profile runs -----

    pub fn save_startup_profile_run(&self, profile: &str, log_ids: &[i64]) -> Result<i64> {
        let ids = log_ids
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        self.conn.execute(
            "INSERT INTO startup_profile_runs (profile, ts, log_ids) VALUES (?1, ?2, ?3)",
            params![profile, crate::now_ts(), ids],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn latest_startup_profile_run(&self, profile: &str) -> Result<Option<Vec<i64>>> {
        let row: Option<(String,)> = self
            .conn
            .query_row(
                "SELECT log_ids FROM startup_profile_runs WHERE profile = ?1 ORDER BY id DESC LIMIT 1",
                params![profile],
                |r| Ok((r.get(0)?,)),
            )
            .optional()?;
        Ok(row.map(|(ids,)| {
            ids.split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect::<Vec<i64>>()
        }))
    }

    // ----- actions journal -----

    pub fn log_action(
        &self,
        action: &str,
        target: &str,
        detail: &str,
        prev_state: Option<&str>,
        ok: bool,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO actions_log (ts, action, target, detail, prev_state, ok) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                crate::now_ts(),
                action,
                target,
                detail,
                prev_state,
                ok as i64
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_actions(&self, limit: usize) -> Result<Vec<ActionLogRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, ts, action, target, detail, prev_state, ok, undone FROM actions_log
             ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(ActionLogRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    action: r.get(2)?,
                    target: r.get(3)?,
                    detail: r.get(4)?,
                    prev_state: r.get(5)?,
                    ok: r.get::<_, i64>(6)? != 0,
                    undone: r.get::<_, i64>(7)? != 0,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_action(&self, id: i64) -> Result<Option<ActionLogRow>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, ts, action, target, detail, prev_state, ok, undone FROM actions_log WHERE id = ?1",
                params![id],
                |r| {
                    Ok(ActionLogRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        action: r.get(2)?,
                        target: r.get(3)?,
                        detail: r.get(4)?,
                        prev_state: r.get(5)?,
                        ok: r.get::<_, i64>(6)? != 0,
                        undone: r.get::<_, i64>(7)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn mark_action_undone(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE actions_log SET undone = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }
}
