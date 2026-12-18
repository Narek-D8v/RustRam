#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rustram_core::rules::CleanupLevel;
use rustram_core::storage::{MemorySnapshotMeta, MemorySnapshotRow};
use rustram_core::{AppConfig, Rules, Store};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

fn err_str(e: impl std::fmt::Display) -> String {
    format!("{:#}", e)
}

fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

#[derive(Clone, Serialize)]
struct MemPoint {
    ts: i64,
    used: u64,
    cached: u64,
    commit: u64,
    commit_limit: u64,
    total: u64,
}

const HISTORY_MAX_SECS: i64 = 3600;
const HISTORY_MIN_STEP_SECS: i64 = 10;

#[derive(Default)]
struct AppState {
    /// Last GitHub check result, so install uses the exact previewed asset.
    update: Mutex<Option<rustram_updater::UpdateStatus>>,
    /// Memory samples for the last hour (in memory, newest last).
    history: Mutex<Vec<MemPoint>>,
    /// Latest processes flagged by the background leak monitor.
    leaks: Mutex<Vec<Value>>,
}

fn open_store() -> Result<Store, String> {
    Store::open_default().map_err(err_str)
}

/// Cheap snapshot options for background sampling and checks.
fn cheap_opts() -> rustram_collect::CollectOptions {
    rustram_collect::CollectOptions {
        expensive: false,
        include_network: false,
        include_tasks: false,
        cpu_sample_ms: 0,
    }
}

#[tauri::command]
async fn get_overview(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let snap = tauri::async_runtime::spawn_blocking(|| {
        let store = Store::open_default().ok();
        // Live overview runs every second: skip the 400 ms CPU sleep and
        // netstat. File signatures stay enabled (cached) so risk scoring
        // remains accurate.
        let opts = rustram_collect::CollectOptions {
            expensive: true,
            include_network: false,
            include_tasks: false,
            cpu_sample_ms: 0,
        };
        rustram_collect::snapshot(&opts, store.as_ref()).map_err(err_str)
    })
    .await
    .map_err(err_str)??;
    let gpu = rustram_collect::gpu_memory();
    let now = rustram_core::now_ts();
    let m = &snap.memory;
    let history = {
        let mut h = state.history.lock().map_err(err_str)?;
        let should_push = h
            .last()
            .map(|p| now - p.ts >= HISTORY_MIN_STEP_SECS)
            .unwrap_or(true);
        if should_push {
            h.push(MemPoint {
                ts: now,
                used: m.used_physical,
                cached: m.cached,
                commit: m.commit_total,
                commit_limit: m.commit_limit,
                total: m.total_physical,
            });
        }
        h.retain(|p| now - p.ts <= HISTORY_MAX_SECS);
        if h.len() > 600 {
            let drop = h.len() - 600;
            h.drain(0..drop);
        }
        h.clone()
    };
    let leaks = state.leaks.lock().map(|l| l.clone()).unwrap_or_default();
    Ok(json!({
        "memory": snap.memory,
        "groups": snap.groups,
        "processes": snap.processes,
        "idle_seconds": snap.idle_seconds,
        "gpu": gpu,
        "history": history,
        "leaks": leaks,
    }))
}

// ------------------------------ memory check ------------------------------

/// Check whether `need_mb` can fit without closing anything, and suggest
/// which processes to close if it cannot.
#[tauri::command]
async fn check_fit(need_mb: u64) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let snap = rustram_collect::snapshot(&cheap_opts(), None).map_err(err_str)?;
        let m = &snap.memory;
        let need = need_mb.saturating_mul(1024 * 1024);
        let free_commit = m.commit_limit.saturating_sub(m.commit_total);
        let headroom = m.available_physical.min(free_commit);
        let enough = need <= headroom;
        let shortfall = need.saturating_sub(headroom);
        let mut suggestions: Vec<Value> = Vec::new();
        let mut acc = 0u64;
        if !enough {
            for p in snap.processes.iter().filter(|p| {
                !rustram_core::is_critical_process(&p.name) && p.private_bytes >= 32 * 1024 * 1024
            }) {
                acc = acc.saturating_add(p.private_bytes);
                suggestions.push(json!({
                    "pid": p.pid,
                    "name": p.name,
                    "app": p.app,
                    "category": p.category,
                    "private_bytes": p.private_bytes,
                    "working_set": p.working_set,
                    "cumulative": acc,
                }));
                if acc >= shortfall || suggestions.len() >= 12 {
                    break;
                }
            }
        }
        Ok(json!({
            "need_bytes": need,
            "enough": enough,
            "shortfall_bytes": shortfall,
            "headroom_bytes": headroom,
            "available_physical": m.available_physical,
            "total_physical": m.total_physical,
            "cached": m.cached,
            "commit_total": m.commit_total,
            "commit_limit": m.commit_limit,
            "free_commit": free_commit,
            "closing_frees": acc,
            "suggestions": suggestions,
            "pagefile_total": m.pagefile_total,
            "pagefile_free": m.pagefile_free,
        }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn save_memory_snapshot() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let store = open_store()?;
        let snap = rustram_collect::snapshot(&cheap_opts(), None).map_err(err_str)?;
        let m = &snap.memory;
        let meta = MemorySnapshotMeta {
            id: 0,
            ts: rustram_core::now_ts(),
            total_physical: m.total_physical,
            used_physical: m.used_physical,
            available_physical: m.available_physical,
            cached: m.cached,
            commit_total: m.commit_total,
            commit_limit: m.commit_limit,
        };
        let rows: Vec<MemorySnapshotRow> = snap
            .processes
            .iter()
            .take(250)
            .map(|p| MemorySnapshotRow {
                pid: p.pid,
                name: p.name.clone(),
                private_bytes: p.private_bytes,
            })
            .collect();
        let id = store.save_memory_snapshot(&meta, &rows).map_err(err_str)?;
        Ok(json!({
            "id": id,
            "ts": meta.ts,
            "used_physical": meta.used_physical,
            "cached": meta.cached,
            "commit_total": meta.commit_total,
            "processes": rows.len(),
        }))
    })
    .await
    .map_err(err_str)?
}

fn snapshot_meta(m: &rustram_core::MemoryBreakdown) -> Value {
    json!({
        "total_physical": m.total_physical,
        "used_physical": m.used_physical,
        "available_physical": m.available_physical,
        "cached": m.cached,
        "commit_total": m.commit_total,
        "commit_limit": m.commit_limit,
    })
}

#[tauri::command]
async fn memory_snapshot_diff() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let store = open_store()?;
        let Some((old, old_rows)) = store.latest_memory_snapshot().map_err(err_str)? else {
            return Ok(json!({"snapshot": null, "message": "Сначала сохраните снимок памяти."}));
        };
        let snap = rustram_collect::snapshot(&cheap_opts(), None).map_err(err_str)?;
        let m = &snap.memory;
        let mut before: HashMap<u32, (String, u64)> = HashMap::new();
        for r in old_rows {
            before.insert(r.pid, (r.name, r.private_bytes));
        }
        let mut after: HashMap<u32, (String, u64)> = HashMap::new();
        for p in &snap.processes {
            after.insert(p.pid, (p.name.clone(), p.private_bytes));
        }
        let mut keys: HashSet<u32> = before.keys().copied().collect();
        keys.extend(after.keys().copied());
        let mut rows: Vec<Value> = Vec::new();
        for pid in keys {
            let (name, b) = before.get(&pid).cloned().unwrap_or_else(|| {
                after
                    .get(&pid)
                    .map(|(n, _)| (n.clone(), 0))
                    .unwrap_or_default()
            });
            let (name_after, a) = after.get(&pid).cloned().unwrap_or_else(|| (name.clone(), 0));
            let delta = a as i64 - b as i64;
            if delta == 0 {
                continue;
            }
            rows.push(json!({
                "pid": pid,
                "name": if name_after.is_empty() { name } else { name_after },
                "before": b,
                "after": a,
                "delta": delta,
            }));
        }
        rows.sort_by(|a, b| {
            b["delta"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["delta"].as_i64().unwrap_or(0))
        });
        rows.truncate(20);
        Ok(json!({
            "snapshot": {
                "id": old.id,
                "ts": old.ts,
                "total_physical": old.total_physical,
                "used_physical": old.used_physical,
                "available_physical": old.available_physical,
                "cached": old.cached,
                "commit_total": old.commit_total,
                "commit_limit": old.commit_limit,
            },
            "current": snapshot_meta(m),
            "processes": rows,
        }))
    })
    .await
    .map_err(err_str)?
}

// ------------------------------ startup entries ------------------------------

#[derive(Clone)]
struct StartupFound {
    entries: Vec<rustram_collect::StartupEntry>,
}

fn load_startup() -> Result<StartupFound, String> {
    let store = open_store().ok();
    let snap = rustram_collect::snapshot(&cheap_opts(), None).map_err(err_str)?;
    let entries = rustram_collect::collect_startup(store.as_ref(), &snap.processes);
    Ok(StartupFound { entries })
}

#[tauri::command]
async fn list_startup() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let found = load_startup()?;
        let audit = rustram_collect::audit_startup(&found.entries);
        Ok(json!({ "entries": found.entries, "audit": audit }))
    })
    .await
    .map_err(err_str)?
}

fn disable_one(
    store: &Store,
    e: &rustram_collect::StartupEntry,
    dry_run: bool,
) -> rustram_actions::ActionResult {
    if !e.can_disable {
        return rustram_actions::ActionResult {
            ok: false,
            dry_run,
            message: if e.risk == "protected" {
                e.risk_reason.clone()
            } else if e.is_disabled() {
                "запись уже отключена".into()
            } else {
                "этот источник нельзя отключить из интерфейса".into()
            },
            log_id: None,
        };
    }
    match e.source.as_str() {
        "registry" | "startup_folder" => {
            let ae = rustram_collect::AutostartEntry {
                hive: if e.source == "startup_folder" {
                    "StartupDir".into()
                } else {
                    e.hive.clone()
                },
                key: e.key.clone(),
                value_name: e.name.clone(),
                command: e.command.clone(),
                exe_path: e.exe_path.clone(),
                exe_name: e.exe_name.clone(),
            };
            rustram_actions::disable_autostart(store, &ae, dry_run)
        }
        "task" => rustram_actions::disable_startup_task(store, &e.name, dry_run),
        _ => rustram_actions::ActionResult {
            ok: false,
            dry_run,
            message: "отключение этого источника не поддерживается".into(),
            log_id: None,
        },
    }
}

#[tauri::command]
async fn disable_startup_entry(id: String, apply: bool) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let found = load_startup()?;
        let Some(e) = found.entries.iter().find(|x| x.id == id) else {
            return Ok(json!({
                "ok": false, "dry_run": !apply,
                "message": "запись автозагрузки не найдена (возможно, уже отключена)",
                "log_id": null
            }));
        };
        let res = disable_one(&store, e, !apply);
        Ok(serde_json::to_value(res).unwrap_or(Value::Null))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn delay_startup_entry(id: String, seconds: u64, apply: bool) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let found = load_startup()?;
        let Some(e) = found.entries.iter().find(|x| x.id == id) else {
            return Ok(json!({
                "ok": false, "dry_run": !apply,
                "message": "запись автозагрузки не найдена", "log_id": null
            }));
        };
        if !e.delay_supported {
            return Ok(json!({
                "ok": false, "dry_run": !apply,
                "message": if e.risk == "protected" { e.risk_reason.clone() } else { "отложенный запуск доступен только для включённых записей реестра".into() },
                "log_id": null
            }));
        }
        let ae = rustram_collect::AutostartEntry {
            hive: e.hive.clone(),
            key: e.key.clone(),
            value_name: e.name.clone(),
            command: e.command.clone(),
            exe_path: e.exe_path.clone(),
            exe_name: e.exe_name.clone(),
        };
        let res = rustram_actions::delay_autostart(&store, &ae, seconds, !apply);
        Ok(serde_json::to_value(res).unwrap_or(Value::Null))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn startup_profile_plan(profile: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let found = load_startup()?;
        let targets: Vec<Value> = found
            .entries
            .iter()
            .filter(|e| rustram_collect::profile_matches(&profile, e))
            .map(|e| {
                json!({
                    "id": e.id,
                    "name": e.name,
                    "source_label": e.source_label,
                    "risk": e.risk,
                    "risk_reason": e.risk_reason,
                    "quiet_flags": e.quiet_flags,
                    "running": e.running,
                    "group_private_bytes": e.group_private_bytes,
                })
            })
            .collect();
        Ok(json!({ "profile": profile, "entries": targets }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn apply_startup_profile(profile: String, apply: bool) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let found = load_startup()?;
        let targets: Vec<&rustram_collect::StartupEntry> = found
            .entries
            .iter()
            .filter(|e| rustram_collect::profile_matches(&profile, e))
            .collect();
        if !apply {
            let plan: Vec<Value> = targets
                .iter()
                .map(|e| {
                    let res = disable_one(&store, e, true);
                    json!({
                        "id": e.id,
                        "name": e.name,
                        "source_label": e.source_label,
                        "dry_run_message": res.message,
                    })
                })
                .collect();
            return Ok(json!({ "profile": profile, "dry_run": true, "entries": plan }));
        }
        let mut log_ids: Vec<i64> = Vec::new();
        let mut results: Vec<Value> = Vec::new();
        for e in &targets {
            let res = disable_one(&store, e, false);
            if res.ok {
                if let Some(id) = res.log_id {
                    log_ids.push(id);
                }
            }
            results.push(json!({
                "id": e.id,
                "name": e.name,
                "ok": res.ok,
                "message": res.message,
            }));
        }
        let run_id = if !log_ids.is_empty() {
            store.save_startup_profile_run(&profile, &log_ids).ok()
        } else {
            None
        };
        Ok(json!({
            "profile": profile,
            "dry_run": false,
            "run_id": run_id,
            "disabled": log_ids.len(),
            "results": results,
        }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn restore_startup_profile(profile: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let ids = store
            .latest_startup_profile_run(&profile)
            .map_err(err_str)?
            .unwrap_or_default();
        let mut restored = 0usize;
        let mut failed: Vec<Value> = Vec::new();
        for id in ids {
            let res = rustram_actions::undo_action(&store, id);
            if res.ok {
                restored += 1;
            } else {
                failed.push(json!({ "log_id": id, "message": res.message }));
            }
        }
        Ok(json!({
            "profile": profile,
            "restored": restored,
            "failed": failed,
            "message": if restored == 0 && failed.is_empty() { "для этого профиля нет сохранённых отключений".to_string() } else { String::new() },
        }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn apply_startup_batch(ids: Vec<String>, apply: bool) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let found = load_startup()?;
        let wanted: HashSet<String> = ids.into_iter().collect();
        let targets: Vec<&rustram_collect::StartupEntry> = found
            .entries
            .iter()
            .filter(|e| wanted.contains(&e.id))
            .collect();
        let mut results: Vec<Value> = Vec::new();
        let mut disabled = 0usize;
        for e in targets {
            let res = disable_one(&store, e, !apply);
            if apply && res.ok {
                disabled += 1;
            }
            results.push(json!({
                "id": e.id,
                "name": e.name,
                "ok": res.ok,
                "dry_run": res.dry_run,
                "message": res.message,
                "log_id": res.log_id,
            }));
        }
        Ok(json!({
            "dry_run": !apply,
            "disabled": disabled,
            "results": results,
        }))
    })
    .await
    .map_err(err_str)?
}

fn startup_ai_facts(e: &rustram_collect::StartupEntry, username: Option<&str>) -> Value {
    let clean = |s: &str| rustram_core::sanitize_text(s, username);
    json!({
        "name": clean(&e.name),
        "display_name": e.display_name.as_deref().map(clean),
        "source": e.source,
        "source_label": e.source_label,
        "command": clean(&e.command),
        "args": clean(&e.args),
        "quiet_flags": e.quiet_flags,
        "quiet_reason": e.quiet_reason,
        "state": e.state,
        "start_type": e.start_type,
        "triggers": e.triggers,
        "path_exists": e.path_exists,
        "signed": e.signed,
        "signature_valid": e.signature_valid,
        "publisher": e.publisher.as_deref().map(clean),
        "sha256": e.sha256,
        "running": e.running,
        "running_processes": e.running_pids.len(),
        "group_private_bytes": e.group_private_bytes,
        "group_working_set": e.group_working_set,
        "risk": e.risk,
        "risk_reason": e.risk_reason,
        "role": e.role,
        "duplicate_group": e.duplicate_group,
    })
}

#[tauri::command]
async fn startup_ai_explain(id: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_store()?;
        let found = load_startup()?;
        let Some(e) = found.entries.iter().find(|x| x.id == id) else {
            return Err("запись автозагрузки не найдена".into());
        };
        let username = std::env::var("USERNAME").ok();
        let facts = startup_ai_facts(e, username.as_deref());
        let cache_key = format!(
            "startup|{}|{}|{}|{}|{}",
            e.source,
            e.sha256
                .clone()
                .or_else(|| e.exe_path.clone())
                .unwrap_or_else(|| e.name.clone()),
            e.args,
            e.quiet_flags.join(","),
            e.state
        );
        let mut ai_val = None;
        let mut ai_error = None;
        let mut ai_facts_used = false;
        match AppConfig::load() {
            Ok(cfg) => {
                ai_facts_used = cfg.general.local_only;
                match tauri::async_runtime::block_on(rustram_ai::analyze_startup(
                    &cfg, &store, &facts, &cache_key,
                )) {
                    Ok(out) => {
                        ai_val = Some(json!({
                            "provider": out.provider,
                            "cached": out.cached,
                            "verdict": out.verdict,
                        }));
                    }
                    Err(err) => ai_error = Some(err.to_string()),
                }
            }
            Err(err) => ai_error = Some(err.to_string()),
        }
        Ok(json!({
            "entry": e,
            "facts": facts,
            "ai": ai_val,
            "ai_error": ai_error,
            "local_only": ai_facts_used,
        }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn scan_disk(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let rules = Rules::load().map_err(err_str)?;
        let summary = rustram_disk::scan_root(std::path::Path::new(&path), &rules).map_err(err_str)?;
        serde_json::to_value(summary).map_err(err_str)
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn list_drives() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows::core::PCWSTR;
            use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW};
            let mut drives: Vec<Value> = Vec::new();
            for ch in b'A'..=b'Z' {
                let letter = ch as char;
                let root = format!("{}:\\", letter);
                let wide: Vec<u16> = std::ffi::OsStr::new(&root)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let ptr = PCWSTR::from_raw(wide.as_ptr());
                let drive_type = unsafe { GetDriveTypeW(ptr) };
                // Unknown and CD-ROM drives are hidden unless they have media.
                if drive_type == 0 || drive_type == 1 || drive_type == 5 { continue; }
                let mut free_available = 0u64;
                let mut total = 0u64;
                let mut free_total = 0u64;
                let ok = unsafe {
                    GetDiskFreeSpaceExW(
                        ptr,
                        Some(&mut free_available),
                        Some(&mut total),
                        Some(&mut free_total),
                    )
                };
                if ok.is_err() || total == 0 { continue; }
                let kind = match drive_type {
                    2 => "removable",
                    3 => "fixed",
                    4 => "network",
                    6 => "ram",
                    _ => "other",
                };
                drives.push(json!({
                    "name": format!("{}:", letter),
                    "path": root,
                    "kind": kind,
                    "total_bytes": total,
                    "free_bytes": free_total.max(free_available),
                    "used_bytes": total.saturating_sub(free_total.max(free_available)),
                }));
            }
            Ok(json!({"drives": drives}))
        }
        #[cfg(not(windows))]
        {
            let _ = move || {};
            Ok(json!({"drives": []}))
        }
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn disk_children(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = rustram_disk::normalize_root(std::path::Path::new(&path));
        if !root.exists() { return Err(format!("путь не найден: {}", root.display())); }
        let mut entries: Vec<Value> = Vec::new();
        if root.is_file() {
            let meta = std::fs::symlink_metadata(&root).map_err(err_str)?;
            let size = if meta.file_type().is_file() { meta.len() } else { 0 };
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
            return Ok(json!({"path": root.to_string_lossy(), "entries": [json!({
                "path": root.to_string_lossy(),
                "name": root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                "size": size,
                "files": 1,
                "mtime": mtime,
                "is_dir": false,
            })]}));
        }
        let read = std::fs::read_dir(&root).map_err(err_str)?;
        for e in read.flatten() {
            let p = e.path();
            let meta = match std::fs::symlink_metadata(&p) { Ok(m) => m, Err(_) => continue };
            let ft = meta.file_type();
            if ft.is_symlink() || is_reparse(&meta) { continue; }
            let name = e.file_name().to_string_lossy().to_string();
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
            if ft.is_file() {
                entries.push(json!({"path": p.to_string_lossy(), "name": name, "size": meta.len(), "files": 1, "mtime": mtime, "is_dir": false}));
            } else if ft.is_dir() {
                // Do not recursively measure every folder here: on a drive root
                // that would mean scanning the entire disk just to list it.
                entries.push(json!({"path": p.to_string_lossy(), "name": name, "size": Value::Null, "files": Value::Null, "mtime": mtime, "is_dir": true}));
            }
        }
        entries.sort_by(|a,b| {
            let ad = a.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
            let bd = b.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
            match (ad, bd) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => {
                    let an = a.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                    let bn = b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
                    an.cmp(&bn)
                }
            }
        });
        Ok(json!({"path": root.to_string_lossy(), "entries": entries}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn disk_large_files(path: String, min_mb: Option<u64>, top: Option<usize>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = rustram_disk::normalize_root(std::path::Path::new(&path));
        if !root.exists() { return Err(format!("путь не найден: {}", root.display())); }
        let min_bytes = min_mb.unwrap_or(100) * 1024 * 1024;
        let limit = top.unwrap_or(50).clamp(1, 500);
        let mut items: Vec<(String, u64)> = Vec::new();
        rustram_disk::walk_files(&root, &mut |p, len| {
            if len >= min_bytes { items.push((p.to_string_lossy().to_string(), len)); }
        });
        items.sort_by(|a,b| b.1.cmp(&a.1));
        items.truncate(limit);
        let files: Vec<Value> = items.into_iter().map(|(p,s)| json!({"path": p, "size": s})).collect();
        Ok(json!({"path": root.to_string_lossy(), "min_bytes": min_bytes, "files": files}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn disk_duplicates(path: String, min_mb: Option<u64>, limit: Option<usize>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = rustram_disk::normalize_root(std::path::Path::new(&path));
        if !root.exists() { return Err(format!("путь не найден: {}", root.display())); }
        let min_bytes = min_mb.unwrap_or(1) * 1024 * 1024;
        let max_groups = limit.unwrap_or(60).clamp(1, 500);
        let mut groups = rustram_disk::dupes::find_duplicates(&root, min_bytes);
        let total_waste: u64 = groups.iter().map(|g| g.size.saturating_mul((g.files.len().saturating_sub(1)) as u64)).sum();
        if groups.len() > max_groups { groups.truncate(max_groups); }
        let out: Vec<Value> = groups.iter().map(|g| json!({
            "size": g.size,
            "hash": g.hash,
            "count": g.files.len(),
            "waste": g.size.saturating_mul((g.files.len().saturating_sub(1)) as u64),
            "files": g.files,
        })).collect();
        Ok(json!({"path": root.to_string_lossy(), "min_bytes": min_bytes, "groups": out, "total_waste": total_waste}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn delete_duplicate_files(paths: Vec<String>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut deleted = Vec::new();
        let mut failed = Vec::new();
        let mut freed: u64 = 0;
        for p in paths {
            let path = std::path::PathBuf::from(&p);
            match rustram_core::protect::check_deletable(&path) {
                Ok(()) => {}
                Err(reason) => { failed.push(json!({"path": p, "error": reason})); continue; }
            }
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            // Reuse the disk crate's recycle-bin helper (only the first file
            // of a group is kept; here we build a one-file "extra" group).
            let dummy = path.with_file_name("__rustram_keep__");
            let group = rustram_disk::dupes::DuplicateGroup { size, hash: String::new(), files: vec![dummy.to_string_lossy().to_string(), p.clone()] };
            let (ok, err) = rustram_disk::dupes::delete_duplicates(&[group], false);
            if !ok.is_empty() { freed += size; deleted.push(json!({"path": p, "size": size})); }
            for (path, error) in err { failed.push(json!({"path": path, "error": error})); }
        }
        Ok(json!({"deleted": deleted, "failed": failed, "freed_bytes": freed}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn snapshot_disk(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let rules = Rules::load().map_err(err_str)?;
        let summary = rustram_disk::scan_root(std::path::Path::new(&path), &rules).map_err(err_str)?;
        let store = open_store()?;
        let id = rustram_disk::save_snapshot(&store, &summary).map_err(err_str)?;
        Ok(json!({
            "id": id,
            "root": summary.root,
            "total_size": summary.total_size,
            "total_files": summary.total_files,
        }))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn disk_diff(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let canon = rustram_disk::normalize_root(std::path::Path::new(&path));
        let store = open_store()?;
        let diff = rustram_disk::diff_snapshots(&store, &canon.to_string_lossy()).map_err(err_str)?;
        Ok(match diff {
            Some(d) => json!({"diff": d}),
            None => json!({"diff": null, "message": "нужно минимум два снимка этого пути"}),
        })
    })
    .await
    .map_err(err_str)?
}

fn parse_level(level: &str) -> Result<CleanupLevel, String> {
    match level.to_lowercase().as_str() {
        "safe" => Ok(CleanupLevel::Safe),
        "recreatable" => Ok(CleanupLevel::Recreatable),
        "tool" => Ok(CleanupLevel::Tool),
        other => Err(format!("неизвестный уровень: {}", other)),
    }
}

#[tauri::command]
async fn clean_plan(level: String, root: Option<String>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let lvl = parse_level(&level)?;
        let rules = Rules::load().map_err(err_str)?;
        let root_path = root.as_deref().map(|r| rustram_disk::normalize_root(std::path::Path::new(r)));
        let items = rustram_disk::plan_clean(&rules, lvl, root_path.as_deref(), 300);
        let total: u64 = items.iter().map(|i| i.size).sum();
        Ok(json!({"items": items, "total_size": total}))
    })
    .await
    .map_err(err_str)?
}

/// Apply exactly the items the user previewed. The plan is NOT recomputed
/// here: rebuilding it between preview and apply is a TOCTOU window where
/// newly matched paths could be deleted without the user seeing them.
#[tauri::command]
async fn apply_clean_plan(items: Vec<rustram_disk::CleanItem>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        for it in &items {
            if !matches!(it.level, CleanupLevel::Safe | CleanupLevel::Recreatable) {
                return Err("через интерфейс можно удалять только уровни safe и recreatable".into());
            }
        }
        let store = open_store()?;
        let outcome = rustram_disk::apply_clean(&items, false);
        // Cleanup must appear in the actions journal like any other action.
        let detail = format!(
            "в корзину: {}; не удалось: {}; освободится: {} байт",
            outcome.removed.len(),
            outcome.failed.len(),
            outcome.freed_bytes
        );
        let _ = store.log_action(
            "clean_disk",
            &format!("{} объектов", items.len()),
            &detail,
            None,
            outcome.failed.is_empty(),
        );
        Ok(json!({"outcome": outcome}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn analyze_process(
    pid: u32,
    use_ai: bool,
    use_web: bool,
    local_only: bool,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        analyze_process_blocking(pid, use_ai, use_web, local_only)
    })
    .await
    .map_err(err_str)?
}

fn analyze_process_blocking(
    pid: u32,
    use_ai: bool,
    use_web: bool,
    local_only: bool,
) -> Result<Value, String> {
    // Store is not Send, so it lives inside this blocking thread only.
    let store = open_store()?;
    let mut cfg = AppConfig::load().map_err(err_str)?;
    // The saved setting is authoritative: a caller cannot weaken it.
    if local_only {
        cfg.general.local_only = true;
    }
    let local_only = cfg.general.local_only;
    let rules = Rules::load().map_err(err_str)?;
    let snap = rustram_collect::snapshot(
        &rustram_collect::CollectOptions::default(),
        Some(&store),
    )
    .map_err(err_str)?;
    let p = snap
        .processes
        .iter()
        .find(|p| p.pid == pid)
        .cloned()
        .ok_or_else(|| format!("процесс с PID {} не найден", pid))?;
    let assessment = rustram_core::assess_process(&p, &rules.meta.known_publishers, snap.idle_seconds);
    let mut facts = p.facts();
    facts.risk_reasons = assessment.reason_summary();
    facts.risk_score = assessment.score;

    let detailed = assessment.level == rustram_core::RiskLevel::Detailed;
    // In local-only mode never contact web services; AI layer itself skips
    // non-local providers, so a local model is still allowed.
    let want_ai = (use_ai || detailed) && !local_only;
    let want_intel = (use_web || detailed || use_ai) && !local_only;
    let mut intel_report = None;
    if want_intel && !cfg.general.local_only {
        let report = tauri::async_runtime::block_on(rustram_intel::check_facts(
            &facts,
            &cfg,
            &store,
            cfg.intel.virustotal,
            true,
        ));
        intel_report = Some(report);
    }
    let mut ai_val = None;
    let mut ai_error = None;
    if want_ai {
        let snippets = intel_report
            .as_ref()
            .map(|r: &rustram_intel::IntelReport| r.snippets.clone())
            .unwrap_or_default();
        match tauri::async_runtime::block_on(rustram_ai::analyze_process(
            &cfg, &store, &facts, &snippets, None, true,
        )) {
            Ok(out) => {
                ai_val = Some(json!({
                    "provider": out.provider,
                    "cached": out.cached,
                    "verdict": out.verdict,
                }));
            }
            Err(e) => ai_error = Some(e.to_string()),
        }
    }
    Ok(json!({
        "process": p,
        "assessment": assessment,
        "facts_for_ai": rustram_ai::sanitize_facts(&facts),
        "intel": intel_report,
        "ai": ai_val,
        "ai_error": ai_error,
        "local_only": cfg.general.local_only,
    }))
}

#[tauri::command]
fn list_actions(limit: Option<usize>) -> Result<Value, String> {
    let store = open_store()?;
    let rows = store.list_actions(limit.unwrap_or(100)).map_err(err_str)?;
    serde_json::to_value(rows).map_err(err_str)
}

#[tauri::command]
fn undo_action(id: i64) -> Result<Value, String> {
    let store = open_store()?;
    Ok(serde_json::to_value(rustram_actions::undo_action(&store, id)).unwrap_or(Value::Null))
}

#[tauri::command]
fn process_action(kind: String, pid: u32, apply: bool) -> Result<Value, String> {
    let store = open_store()?;
    let dry = !apply;
    let res = match kind.as_str() {
        "kill" => rustram_actions::kill_process(&store, pid, dry),
        "suspend" => rustram_actions::suspend_process(&store, pid, dry),
        "resume" => rustram_actions::resume_process(&store, pid, dry),
        "empty_working_set" => rustram_actions::empty_working_set(&store, pid, dry),
        "eco" => rustram_actions::set_eco_qos(&store, pid, dry),
        other => rustram_actions::ActionResult {
            ok: false,
            dry_run: dry,
            message: format!("неизвестное действие '{}'", other),
            log_id: None,
        },
    };
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

#[tauri::command]
fn service_action(kind: String, name: String, apply: bool) -> Result<Value, String> {
    let store = open_store()?;
    let dry = !apply;
    let res = match kind.as_str() {
        "stop" => rustram_actions::stop_service(&store, &name, dry),
        "start" => rustram_actions::start_service(&store, &name, dry),
        "disable" => rustram_actions::disable_service(&store, &name, dry),
        "enable" => rustram_actions::enable_service(&store, &name, dry),
        other => rustram_actions::ActionResult {
            ok: false,
            dry_run: dry,
            message: format!("неизвестное действие '{}'", other),
            log_id: None,
        },
    };
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

#[tauri::command]
fn disable_autostart(name: String, apply: bool) -> Result<Value, String> {
    let store = open_store()?;
    let entries = rustram_collect::list_autostart();
    let lower = name.to_lowercase();
    let entry = entries.into_iter().find(|e| {
        e.value_name.to_lowercase() == lower
            || e.value_name.to_lowercase().contains(&lower)
            || e.exe_name
                .as_deref()
                .map(|n| n.to_lowercase() == lower)
                .unwrap_or(false)
    });
    match entry {
        Some(e) => {
            let res = rustram_actions::disable_autostart(&store, &e, !apply);
            Ok(serde_json::to_value(res).unwrap_or(Value::Null))
        }
        None => Ok(json!({"ok": false, "dry_run": !apply, "message": format!("автозагрузка '{}' не найдена", name), "log_id": null})),
    }
}

#[tauri::command]
fn get_config_info() -> Result<Value, String> {
    let cfg = AppConfig::load().map_err(err_str)?;
    // Show only providers the user actually saved. No built-in cards unless
    // they exist in config.toml.
    let ai = cfg.ai.clone().unwrap_or_else(|| rustram_core::config::AiConfig {
        default: String::new(),
        fallback: Vec::new(),
        providers: std::collections::BTreeMap::new(),
    });
    let providers: Vec<Value> = ai
        .providers
        .iter()
        .map(|(name, p)| {
            json!({
                "name": name,
                "kind": p.kind,
                "base_url": p.base_url_or_default(),
                "model": p.model,
                "api_key_env": p.api_key_env,
                "local": p.is_local(),
                "key_present": rustram_core::secrets::has_api_key(name, Some(p)),
                "is_default": ai.default == *name,
            })
        })
        .collect();
    let intel = &cfg.intel;
    Ok(json!({
        "config_path": AppConfig::config_path(),
        "version": rustram_updater::CURRENT_VERSION,
        "releases_url": rustram_updater::RELEASES_URL,
        "local_only": cfg.general.local_only,
        "default_provider": ai.default,
        "fallback": ai.fallback,
        "providers": providers,
        "intel": {
            "virustotal": intel.virustotal,
            "brave": intel.brave,
            "tavily": intel.tavily,
            "searxng": intel.searxng,
            "searxng_url": intel.searxng_url,
        },
        "intel_keys": {
            "virustotal": rustram_intel::virustotal_key().is_some(),
            "brave": rustram_intel::brave_key().is_some(),
            "tavily": rustram_intel::tavily_key().is_some(),
        },
        "intel_sources": rustram_intel::sources_status(&cfg),
        "elevated": rustram_helper::is_elevated(),
    }))
}

#[derive(Deserialize)]
struct ProviderPayload {
    name: String,
    kind: String,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: String,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    clear_key: bool,
}

#[derive(Deserialize)]
struct AiSettingsPayload {
    local_only: bool,
    default_provider: String,
    #[serde(default)]
    fallback: Vec<String>,
    providers: Vec<ProviderPayload>,
}

#[tauri::command]
fn save_ai_settings(payload: AiSettingsPayload) -> Result<Value, String> {
    let mut cfg = AppConfig::load().map_err(err_str)?;
    let mut ai = cfg.ai();
    if payload.providers.is_empty() {
        return Err("нет провайдеров для сохранения".into());
    }
    ai.default = payload.default_provider.trim().to_string();
    ai.fallback = payload.fallback;
    let mut next_providers = std::collections::BTreeMap::new();
    let mut key_errors = Vec::new();
    for p in payload.providers {
        let name = p.name.trim().to_lowercase();
        if name.is_empty() {
            continue;
        }
        if p.clear_key {
            if let Err(e) = rustram_core::secrets::delete_api_key(&name) {
                key_errors.push(format!("{}: {}", name, e));
            }
        }
        if let Some(key) = p.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            if let Err(e) = rustram_core::secrets::set_api_key(&name, key) {
                key_errors.push(format!("{}: {}", name, e));
            }
        }
        next_providers.insert(
            name,
            rustram_core::config::ProviderConfig {
                kind: if p.kind.trim().is_empty() { "openai".into() } else { p.kind.trim().to_string() },
                base_url: p.base_url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
                model: p.model.trim().to_string(),
                api_key_env: p.api_key_env.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
            },
        );
    }
    if !next_providers.contains_key(&ai.default) {
        return Err(format!("провайдер '{}' не найден", ai.default));
    }
    ai.providers = next_providers;
    cfg.general.local_only = payload.local_only;
    cfg.ai = Some(ai);
    cfg.save().map_err(err_str)?;
    Ok(json!({"ok": key_errors.is_empty(), "key_errors": key_errors, "config_path": AppConfig::config_path()}))
}

#[derive(Deserialize)]
struct IntelSettingsPayload {
    virustotal: bool,
    brave: bool,
    tavily: bool,
    searxng: bool,
    #[serde(default)]
    searxng_url: String,
    #[serde(default)]
    keys: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    clear_keys: Vec<String>,
}

#[tauri::command]
fn save_intel_settings(payload: IntelSettingsPayload) -> Result<Value, String> {
    let mut cfg = AppConfig::load().map_err(err_str)?;
    cfg.intel.virustotal = payload.virustotal;
    cfg.intel.brave = payload.brave;
    cfg.intel.tavily = payload.tavily;
    cfg.intel.searxng = payload.searxng;
    cfg.intel.searxng_url = payload.searxng_url.trim().to_string();
    let mut key_errors = Vec::new();
    for name in &payload.clear_keys {
        let n = name.to_lowercase();
        if ["virustotal", "brave", "tavily"].contains(&n.as_str()) {
            if let Err(e) = rustram_core::secrets::delete_api_key(&n) {
                key_errors.push(format!("{}: {}", n, e));
            }
        }
    }
    for (name, key) in &payload.keys {
        let n = name.to_lowercase();
        let key = key.trim();
        if key.is_empty() || !["virustotal", "brave", "tavily"].contains(&n.as_str()) {
            continue;
        }
        if let Err(e) = rustram_core::secrets::set_api_key(&n, key) {
            key_errors.push(format!("{}: {}", n, e));
        }
    }
    cfg.save().map_err(err_str)?;
    Ok(json!({"ok": key_errors.is_empty(), "key_errors": key_errors}))
}

#[derive(Deserialize)]
struct ProviderTestPayload {
    name: String,
    kind: String,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: String,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
}

fn provider_payload_config(p: &ProviderTestPayload) -> rustram_core::config::ProviderConfig {
    rustram_core::config::ProviderConfig {
        kind: if p.kind.trim().is_empty() { "openai".into() } else { p.kind.trim().to_string() },
        base_url: p.base_url.as_ref().map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
        model: p.model.trim().to_string(),
        api_key_env: p.api_key_env.as_ref().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
    }
}

fn payload_api_key(name: &str, pcfg: &rustram_core::config::ProviderConfig, typed: &Option<String>) -> Option<String> {
    typed
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .or_else(|| rustram_core::secrets::get_api_key(name, Some(pcfg)))
}

#[tauri::command]
async fn list_models(payload: ProviderTestPayload) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let name = payload.name.trim().to_lowercase();
        let pcfg = provider_payload_config(&payload);
        let key = payload_api_key(&name, &pcfg, &payload.api_key);
        let models = tauri::async_runtime::block_on(rustram_ai::provider::list_models_for(&name, &pcfg, key))
            .map_err(err_str)?;
        Ok(json!({"models": models}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn test_ai_provider(payload: ProviderTestPayload) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let name = payload.name.trim().to_lowercase();
        let pcfg = provider_payload_config(&payload);
        let key = payload_api_key(&name, &pcfg, &payload.api_key);
        let model = pcfg.model.clone();
        let p = rustram_ai::provider::build_provider_from_config(&name, &pcfg, key).map_err(err_str)?;
        let answer = tauri::async_runtime::block_on(p.complete(
            "You are a connection test. Reply with one short word: OK",
            "ping",
        ))
        .map_err(err_str)?;
        let brief: String = answer.trim().chars().take(200).collect();
        Ok(json!({"ok": true, "model": model, "answer": brief}))
    })
    .await
    .map_err(err_str)?
}

fn valid_http_url(url: &str) -> bool {
    let lower = url.trim().to_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(windows)]
fn shell_execute(action: &str, target: &str, params: Option<&str>) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let to_wide = |s: &str| -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    };
    let action_w = to_wide(action);
    let target_w = to_wide(target);
    let params_w = params.map(to_wide);
    let params_ptr = params_w
        .as_ref()
        .map(|v| PCWSTR(v.as_ptr()))
        .unwrap_or_else(PCWSTR::null);
    let result = unsafe {
        ShellExecuteW(
            HWND(std::ptr::null_mut()),
            PCWSTR(action_w.as_ptr()),
            PCWSTR(target_w.as_ptr()),
            params_ptr,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute returns an HINSTANCE whose numeric value is an error code
    // <= 32 on failure, and > 32 on success.
    let code = result.0 as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(format!(
            "ShellExecute '{}' завершился с кодом {}",
            target, code
        ))
    }
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !valid_http_url(&url) {
        return Err("разрешены только ссылки http/https без пробелов и управляющих символов".into());
    }
    #[cfg(windows)]
    {
        shell_execute("open", &url, None)?;
    }
    Ok(())
}

#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> {
    let p = std::path::Path::new(&path);
    if !p.exists() {
        return Err("путь не найден".into());
    }
    #[cfg(windows)]
    {
        if p.is_file() {
            // Pass /select, in lpParameters and the full path in lpFile so
            // quotes in the path cannot break the command line.
            let params = format!("/select,\"{}\"", path);
            shell_execute("open", "explorer.exe", Some(&params))?;
        } else {
            shell_execute("open", &path, None)?;
        }
    }
    Ok(())
}

#[tauri::command]
fn copy_text(text: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut child = std::process::Command::new("clip")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(err_str)?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).map_err(err_str)?;
        }
        let _ = child.wait();
    }
    Ok(())
}

// ------------------------------ updates ------------------------------

#[tauri::command]
async fn check_update(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let status = rustram_updater::check().await.map_err(err_str)?;
    *state.update.lock().map_err(err_str)? = Some(status.clone());
    serde_json::to_value(status).map_err(err_str)
}

#[tauri::command]
async fn install_update(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    // Use the checked release: never silently switch to a different asset
    // between the preview and the actual download.
    let cached = state.update.lock().map_err(err_str)?.clone();
    let status = match cached {
        Some(s) if s.release.is_some() => s,
        _ => rustram_updater::check().await.map_err(err_str)?,
    };
    let release = status.release.clone().ok_or_else(|| "Нет доступного релиза".to_string())?;
    let asset = rustram_updater::pick_asset(&release).map_err(err_str)?;
    let exe = std::env::current_exe().map_err(err_str)?;
    let app_dir = exe
        .parent()
        .ok_or_else(|| "не удалось определить папку приложения".to_string())?
        .to_path_buf();
    if !rustram_updater::is_writable(&app_dir) {
        return Err("папка приложения не доступна для записи: запустите RustRam от имени администратора или распакуйте его в пользовательскую папку".to_string());
    }
    let staging = rustram_updater::staging_dir(&status.latest_version).map_err(err_str)?;
    let archive = rustram_updater::download(&asset, &staging).await.map_err(err_str)?;
    let extracted = rustram_updater::extract(&archive, &staging.join("app")).map_err(err_str)?;
    rustram_updater::spawn_apply(&extracted, &app_dir, std::process::id(), &exe).map_err(err_str)?;
    Ok(json!({
        "ok": true,
        "version": status.latest_version,
        "asset": asset.name,
        "size": asset.size,
        "message": "обновление скачано и проверено; приложение закроется и будет перезапущено",
    }))
}

#[tauri::command]
fn close_for_update(app: tauri::AppHandle) {
    app.exit(0);
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_overview,
            scan_disk,
            list_drives,
            disk_children,
            disk_large_files,
            disk_duplicates,
            delete_duplicate_files,
            snapshot_disk,
            disk_diff,
            clean_plan,
            apply_clean_plan,
            analyze_process,
            list_actions,
            undo_action,
            process_action,
            service_action,
            disable_autostart,
            get_config_info,
            save_ai_settings,
            save_intel_settings,
            list_models,
            test_ai_provider,
            open_url,
            open_in_explorer,
            copy_text,
            check_update,
            install_update,
            close_for_update,
            check_fit,
            save_memory_snapshot,
            memory_snapshot_diff,
            list_startup,
            disable_startup_entry,
            delay_startup_entry,
            startup_profile_plan,
            apply_startup_profile,
            restore_startup_profile,
            apply_startup_batch,
            startup_ai_explain,
        ])
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            setup_tray(app)?;
            spawn_monitor(app.handle().clone());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("ошибка запуска RustRam");
}

// ------------------------------ tray, notifications, leak monitor ------------------------------

fn show_main_window(app: &tauri::AppHandle) {
    use tauri::Manager;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn setup_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use tauri::Manager;

    let show_i = MenuItem::with_id(app, "show", "Открыть RustRam", true, None::<&str>)?;
    let hide_i = MenuItem::with_id(app, "hide", "Скрыть окно", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_i = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_i, &hide_i, &sep, &quit_i])?;

    let mut builder = TrayIconBuilder::with_id("main-tray")
        .tooltip("RustRam")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "hide" => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;

    // Closing the window hides it to the tray; background monitoring keeps
    // working. Quit is available from the tray menu.
    if let Some(win) = app.get_webview_window("main") {
        let w = win.clone();
        win.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = w.hide();
            }
        });
    }
    Ok(())
}

fn notify(app: &tauri::AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

fn leak_key(v: &Value) -> Option<String> {
    Some(format!(
        "{}:{}",
        v.get("name")?.as_str()?,
        v.get("pid")?.as_u64()?
    ))
}

/// Sample processes and return those whose private bytes have only grown.
/// Mirrors the CLI `leaks` check: every 60 s, 5 samples, at least 100 MB.
fn run_leak_check() -> Result<Vec<Value>, String> {
    const MIN_SAMPLES: usize = 5;
    const MIN_GROWTH_BYTES: u64 = 100 * 1024 * 1024;
    let store = open_store()?;
    let now = rustram_core::now_ts();
    let _ = store.prune_leak_samples(now - 48 * 3600);
    let snap = rustram_collect::snapshot(&cheap_opts(), None).map_err(err_str)?;
    for p in &snap.processes {
        let _ = store.insert_leak_sample(now, p.pid, &p.name, p.private_bytes, p.working_set);
    }
    let samples = store.leak_samples_since(now - 3600).map_err(err_str)?;
    let mut series: BTreeMap<u32, (String, Vec<(i64, u64)>)> = BTreeMap::new();
    for (t, pid, name, private_bytes) in samples {
        let e = series.entry(pid).or_insert_with(|| (name.clone(), Vec::new()));
        e.1.push((t, private_bytes));
    }
    let mut flagged: Vec<Value> = Vec::new();
    for (pid, (name, points)) in &series {
        if points.len() < MIN_SAMPLES {
            continue;
        }
        let mut monotonic = true;
        let mut prev = points[0].1;
        for (_, v) in points.iter().skip(1) {
            if *v < prev {
                monotonic = false;
                break;
            }
            prev = *v;
        }
        let growth = points.last().map(|p| p.1).unwrap_or(0).saturating_sub(points[0].1);
        if monotonic && growth >= MIN_GROWTH_BYTES {
            flagged.push(json!({
                "pid": pid,
                "name": name,
                "samples": points.len(),
                "growth_bytes": growth,
                "first_bytes": points[0].1,
                "last_bytes": points.last().map(|p| p.1).unwrap_or(0),
            }));
        }
    }
    flagged.sort_by(|a, b| {
        b["growth_bytes"]
            .as_u64()
            .cmp(&a["growth_bytes"].as_u64())
    });
    Ok(flagged)
}

fn spawn_monitor(app: tauri::AppHandle) {
    use tauri::Manager;
    std::thread::spawn(move || {
        let mut tick: u64 = 0;
        let mut commit_warned_at: i64 = 0;
        let mut leak_notified: HashMap<String, i64> = HashMap::new();
        let mut leak_active: HashSet<String> = HashSet::new();
        loop {
            let now = rustram_core::now_ts();
            let m = rustram_collect::system_memory();
            let ram_pct = if m.total_physical > 0 {
                (m.used_physical as f64 / m.total_physical as f64 * 100.0).round() as u64
            } else {
                0
            };
            let commit_pct = if m.commit_limit > 0 {
                (m.commit_total as f64 / m.commit_limit as f64 * 100.0).round() as u64
            } else {
                0
            };
            if let Some(tray) = app.tray_by_id("main-tray") {
                let _ = tray.set_tooltip(Some(format!(
                    "RustRam — RAM {}% · commit {}%",
                    ram_pct, commit_pct
                )));
            }
            if commit_pct >= 85 && now - commit_warned_at >= 1800 {
                commit_warned_at = now;
                notify(
                    &app,
                    "RustRam: память почти закончилась",
                    &format!(
                        "Commit {}% ({} из {}). Закройте лишние программы или увеличьте файл подкачки.",
                        commit_pct,
                        rustram_core::fmt_bytes(m.commit_total),
                        rustram_core::fmt_bytes(m.commit_limit)
                    ),
                );
            }
            if tick % 6 == 0 {
                if let Ok(flagged) = run_leak_check() {
                    let active: HashSet<String> =
                        flagged.iter().filter_map(leak_key).collect();
                    if let Ok(st) = app.try_state::<AppState>().ok_or(()) {
                        if let Ok(mut leaks) = st.leaks.lock() {
                            *leaks = flagged.clone();
                        }
                    }
                    for f in &flagged {
                        let Some(key) = leak_key(f) else { continue };
                        let last = leak_notified.get(&key).copied().unwrap_or(0);
                        if !leak_active.contains(&key) && now - last >= 1800 {
                            leak_notified.insert(key.clone(), now);
                            let name = f["name"].as_str().unwrap_or("процесс");
                            let pid = f["pid"].as_u64().unwrap_or(0);
                            let growth = f["growth_bytes"].as_u64().unwrap_or(0);
                            let samples = f["samples"].as_u64().unwrap_or(0);
                            notify(
                                &app,
                                "RustRam: возможна утечка памяти",
                                &format!(
                                    "{} (PID {}) вырос на {} за {} замеров",
                                    name,
                                    pid,
                                    rustram_core::fmt_bytes(growth),
                                    samples
                                ),
                            );
                        }
                    }
                    leak_active = active;
                }
            }
            tick = tick.wrapping_add(1);
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
    });
}
