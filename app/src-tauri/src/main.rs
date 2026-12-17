#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rustram_core::rules::CleanupLevel;
use rustram_core::{AppConfig, Rules, Store};
use serde::Deserialize;
use serde_json::{json, Value};

fn err_str(e: impl std::fmt::Display) -> String {
    format!("{:#}", e)
}

#[derive(Default)]
struct AppState {
    /// Last GitHub check result, so install uses the exact previewed asset.
    update: std::sync::Mutex<Option<rustram_updater::UpdateStatus>>,
}

fn open_store() -> Result<Store, String> {
    Store::open_default().map_err(err_str)
}

#[tauri::command]
async fn get_overview() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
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
        let snap = rustram_collect::snapshot(&opts, store.as_ref())
        .map_err(err_str)?;
        Ok(json!({
            "memory": snap.memory,
            "groups": snap.groups,
            "processes": snap.processes,
            "idle_seconds": snap.idle_seconds,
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
    let ai = cfg.ai();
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

#[tauri::command]
async fn list_models(provider: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = AppConfig::load().map_err(err_str)?;
        let ai = cfg.ai();
        let models = tauri::async_runtime::block_on(rustram_ai::provider::list_models(&provider, &ai))
            .map_err(err_str)?;
        Ok(json!({"models": models}))
    })
    .await
    .map_err(err_str)?
}

#[tauri::command]
async fn test_ai_provider(provider: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = AppConfig::load().map_err(err_str)?;
        let ai = cfg.ai();
        let p = rustram_ai::provider::build_provider(&provider, &ai).map_err(err_str)?;
        let model = ai.providers.get(&provider).map(|x| x.model.clone()).unwrap_or_default();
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
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска RustRam");
}
