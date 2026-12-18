//! Actions: dry-run by default, journal every applied action, support rollback
//! for services and autostart. Every process action re-checks PID identity.

use rustram_collect::autostart::AutostartEntry;
use rustram_collect::process_identity;
use rustram_core::Store;
use rustram_helper::{invoke, HelperRequest, HelperResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub message: String,
    pub log_id: Option<i64>,
}

fn dry(message: impl Into<String>) -> ActionResult {
    ActionResult {
        ok: true,
        dry_run: true,
        message: message.into(),
        log_id: None,
    }
}

fn fail(message: impl Into<String>) -> ActionResult {
    ActionResult {
        ok: false,
        dry_run: false,
        message: message.into(),
        log_id: None,
    }
}

fn finish(
    store: &Store,
    action: &str,
    target: &str,
    result: HelperResponse,
    prev_state: Option<serde_json::Value>,
) -> ActionResult {
    let prev_str = prev_state.map(|v| v.to_string());
    let log_id = store
        .log_action(action, target, &result.message, prev_str.as_deref(), result.ok)
        .ok();
    ActionResult {
        ok: result.ok,
        dry_run: false,
        message: result.message,
        log_id,
    }
}

fn process_name(exe: Option<&str>) -> String {
    exe.and_then(|e| std::path::Path::new(e).file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Resolve identity and block critical processes early.
fn prepare_pid(pid: u32) -> Result<(u64, Option<String>), String> {
    let id = process_identity(pid).ok_or_else(|| format!("процесс с PID {} не найден", pid))?;
    if let Some(exe) = &id.exe {
        let name = process_name(Some(exe));
        if rustram_core::is_critical_process(&name) {
            return Err(format!(
                "процесс '{}' критичный: RustRam не выполняет с ним действия",
                name
            ));
        }
    }
    Ok((id.start_time, id.exe))
}

fn process_request(
    store: &Store,
    action: &str,
    pid: u32,
    dry_run: bool,
    dry_text: String,
    make: impl FnOnce(u32, u64, Option<String>) -> HelperRequest,
    prev_state: Option<serde_json::Value>,
) -> ActionResult {
    let (start_time, exe) = match prepare_pid(pid) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if dry_run {
        return dry(format!("{} (PID {}, {})", dry_text, pid, exe.clone().unwrap_or_default()));
    }
    // Re-check right before the call: PID could be reused.
    let now = match process_identity(pid) {
        Some(i) => i,
        None => return fail(format!("процесс {} завершился до выполнения действия", pid)),
    };
    if now.start_time != start_time || now.exe != exe {
        return fail("PID уже принадлежит другому процессу: действие отменено");
    }
    let req = make(pid, start_time, exe);
    let resp = invoke(&req);
    let target = format!("{} (PID {})", req_target_name(action), pid);
    finish(store, action, &target, resp, prev_state)
}

fn req_target_name(action: &str) -> &'static str {
    match action {
        "kill_process" => "процесс",
        "suspend_process" => "процесс",
        "resume_process" => "процесс",
        "empty_working_set" => "процесс",
        "set_eco_qos" => "процесс",
        _ => "объект",
    }
}

pub fn kill_process(store: &Store, pid: u32, dry_run: bool) -> ActionResult {
    process_request(
        store,
        "kill_process",
        pid,
        dry_run,
        "остановить процесс".into(),
        |pid, start, exe| HelperRequest::KillProcess {
            pid,
            expected_start_time: start,
            expected_exe: exe,
        },
        None,
    )
}

pub fn suspend_process(store: &Store, pid: u32, dry_run: bool) -> ActionResult {
    let pid_for_prev = pid;
    let (start_time, exe) = match prepare_pid(pid) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if dry_run {
        return dry(format!(
            "приостановить процесс (PID {}, {}); память останется, программа замрёт",
            pid,
            exe.clone().unwrap_or_default()
        ));
    }
    let prev = json!({"pid": pid_for_prev, "start_time": start_time, "exe": exe});
    let req = HelperRequest::SuspendProcess {
        pid,
        expected_start_time: start_time,
        expected_exe: exe,
    };
    let resp = invoke(&req);
    finish(store, "suspend_process", &format!("процесс (PID {})", pid), resp, Some(prev))
}

pub fn resume_process(store: &Store, pid: u32, dry_run: bool) -> ActionResult {
    process_request(
        store,
        "resume_process",
        pid,
        dry_run,
        "возобновить процесс".into(),
        |pid, start, exe| HelperRequest::ResumeProcess {
            pid,
            expected_start_time: start,
            expected_exe: exe,
        },
        None,
    )
}

pub fn empty_working_set(store: &Store, pid: u32, dry_run: bool) -> ActionResult {
    process_request(
        store,
        "empty_working_set",
        pid,
        dry_run,
        "очистить рабочий набор (цифра упадёт временно, возможны подтормаживания)".into(),
        |pid, start, exe| HelperRequest::EmptyWorkingSet {
            pid,
            expected_start_time: start,
            expected_exe: exe,
        },
        None,
    )
}

pub fn set_eco_qos(store: &Store, pid: u32, dry_run: bool) -> ActionResult {
    process_request(
        store,
        "set_eco_qos",
        pid,
        dry_run,
        "понизить приоритет (меньше CPU и батареи, память не освобождается)".into(),
        |pid, start, exe| HelperRequest::SetEcoQos {
            pid,
            expected_start_time: start,
            expected_exe: exe,
        },
        None,
    )
}

// ------------------------- services -------------------------

fn query_start_type(name: &str) -> Option<u32> {
    let resp = invoke(&HelperRequest::QueryServiceStartup {
        name: name.to_string(),
    });
    if !resp.ok {
        return None;
    }
    resp.data
        .and_then(|d| d.get("start_type").and_then(|v| v.as_u64()))
        .map(|v| v as u32)
}

pub fn stop_service(store: &Store, name: &str, dry_run: bool) -> ActionResult {
    if dry_run {
        return dry(format!(
            "остановить службу '{}' (понадобятся права администратора; откат: запуск службы)",
            name
        ));
    }
    let prev = json!({"started": true});
    let resp = invoke(&HelperRequest::StopService {
        name: name.to_string(),
    });
    finish(store, "stop_service", name, resp, Some(prev))
}

pub fn start_service(store: &Store, name: &str, dry_run: bool) -> ActionResult {
    if dry_run {
        return dry(format!("запустить службу '{}'", name));
    }
    let resp = invoke(&HelperRequest::StartService {
        name: name.to_string(),
    });
    finish(store, "start_service", name, resp, None)
}

pub fn disable_service(store: &Store, name: &str, dry_run: bool) -> ActionResult {
    let prev = query_start_type(name);
    if dry_run {
        return match prev {
            Some(s) => dry(format!(
                "отключить службу '{}' (текущий тип запуска {}, откат вернёт его)",
                name, s
            )),
            None => dry(format!(
                "отключить службу '{}' (не удалось заранее узнать тип запуска; понадобятся права администратора)",
                name
            )),
        };
    }
    let resp = invoke(&HelperRequest::DisableService {
        name: name.to_string(),
    });
    let prev_state = prev.map(|s| json!({"start_type": s}));
    finish(store, "disable_service", name, resp, prev_state)
}

pub fn enable_service(store: &Store, name: &str, dry_run: bool) -> ActionResult {
    let prev = query_start_type(name);
    if dry_run {
        return match prev {
            Some(s) => dry(format!(
                "включить службу '{}' (запуск вручную; текущий тип запуска {})",
                name, s
            )),
            None => dry(format!("включить службу '{}'", name)),
        };
    }
    let resp = invoke(&HelperRequest::EnableService {
        name: name.to_string(),
    });
    let prev_state = prev.map(|s| json!({"start_type": s}));
    finish(store, "enable_service", name, resp, prev_state)
}

// ------------------------- autostart -------------------------

pub fn disable_autostart(store: &Store, entry: &AutostartEntry, dry_run: bool) -> ActionResult {
    if dry_run {
        return dry(format!(
            "отключить автозагрузку '{}' ({}\\{}): программа перестанет запускаться сама; вернуть можно откатом",
            entry.value_name, entry.hive, entry.key
        ));
    }
    let prev = json!({
        "hive": entry.hive,
        "key": entry.key,
        "value_name": entry.value_name,
        "command": entry.command,
    });
    let resp = if entry.hive == "StartupDir" {
        // Startup folder file: move to our backup location, undo restores it.
        match std::fs::rename(
            &entry.command,
            backup_path_for(&entry.value_name),
        ) {
            Ok(()) => HelperResponse::ok("файл из папки автозагрузки убран в резервную копию RustRam"),
            Err(e) => HelperResponse::err(format!("не удалось убрать файл автозагрузки: {}", e)),
        }
    } else {
        invoke(&HelperRequest::DisableAutostart {
            hive: entry.hive.clone(),
            key: entry.key.clone(),
            value_name: entry.value_name.clone(),
        })
    };
    finish(
        store,
        "disable_autostart",
        &format!("{} ({})", entry.value_name, entry.hive),
        resp,
        Some(prev),
    )
}

// ------------------------- delayed autostart / scheduled tasks -------------------------

fn b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn split_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut has = false;
    for c in args.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                has = true;
            }
            c if c.is_whitespace() && !quoted => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// Build a command that waits `seconds` after logon and then starts the same
/// program with the same arguments (PowerShell encoded command, hidden).
fn build_delayed_command(original: &str, seconds: u64) -> Option<String> {
    let cmd = original.trim();
    if cmd.is_empty() {
        return None;
    }
    let (exe, args) = if let Some(rest) = cmd.strip_prefix('"') {
        let end = rest.find('"')?;
        (rest[..end].to_string(), rest[end + 1..].trim().to_string())
    } else {
        let lower = cmd.to_lowercase();
        let pos = lower.find(".exe")?;
        (
            cmd[..pos + 4].trim().to_string(),
            cmd[pos + 4..].trim().to_string(),
        )
    };
    if exe.is_empty() {
        return None;
    }
    let exe_esc = exe.replace('\'', "''");
    let args = split_args(&args);
    let mut script = format!(
        "Start-Sleep -Seconds {}; Start-Process -FilePath '{}'",
        seconds, exe_esc
    );
    if !args.is_empty() {
        let list: Vec<String> = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect();
        script.push_str(&format!(" -ArgumentList @({})", list.join(",")));
    }
    // UTF-16LE base64 for powershell -EncodedCommand.
    let mut utf16 = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    Some(format!(
        "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand {}",
        b64(&utf16)
    ))
}

pub fn delay_autostart(
    store: &Store,
    entry: &AutostartEntry,
    seconds: u64,
    dry_run: bool,
) -> ActionResult {
    if entry.hive == "StartupDir" {
        return fail("отложенный запуск поддерживается только для записей реестра");
    }
    let secs = seconds.clamp(5, 600);
    let new_command = match build_delayed_command(&entry.command, secs) {
        Some(c) => c,
        None => return fail("не удалось разобрать командную строку записи"),
    };
    if dry_run {
        return dry(
            format!(
                "запускать '{}' через {} с после входа (вместо сразу); вернуть можно откатом",
                entry.value_name, secs
            ),
        );
    }
    let prev = json!({
        "hive": entry.hive,
        "key": entry.key,
        "value_name": entry.value_name,
        "command": entry.command,
        "delay_seconds": secs,
    });
    let resp = invoke(&HelperRequest::RestoreAutostart {
        hive: entry.hive.clone(),
        key: entry.key.clone(),
        value_name: entry.value_name.clone(),
        command: new_command,
    });
    let resp = if resp.ok {
        HelperResponse::ok(format!(
            "автозагрузка '{}' будет запускаться через {} с после входа",
            entry.value_name, secs
        ))
    } else {
        resp
    };
    finish(
        store,
        "delay_autostart",
        &format!("{} ({})", entry.value_name, entry.hive),
        resp,
        Some(prev),
    )
}

#[cfg(windows)]
fn schtasks_change(task: &str, flag: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("schtasks")
        .args(["/Change", "/TN", task, flag])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("не удалось запустить schtasks: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "schtasks завершился с ошибкой (нужны права администратора для системной задачи): {}",
            err.trim()
        ))
    }
}

#[cfg(not(windows))]
fn schtasks_change(_task: &str, _flag: &str) -> Result<(), String> {
    Err("задачи планировщика поддерживаются только в Windows".into())
}

pub fn disable_startup_task(store: &Store, task: &str, dry_run: bool) -> ActionResult {
    if dry_run {
        return dry(format!(
            "отключить задачу планировщика '{}' (откат включит её обратно)",
            task
        ));
    }
    // Save the task XML before changing it, so the journal keeps the full state.
    let xml = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("schtasks")
            .args(["/Query", "/TN", task, "/XML"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
    };
    let prev = json!({"task": task, "xml": xml});
    let resp = match schtasks_change(task, "/DISABLE") {
        Ok(()) => HelperResponse::ok(format!("задача '{}' отключена", task)),
        Err(e) => HelperResponse::err(e),
    };
    finish(
        store,
        "disable_startup_task",
        task,
        resp,
        Some(prev),
    )
}

pub fn enable_startup_task(store: &Store, task: &str, dry_run: bool) -> ActionResult {
    if dry_run {
        return dry(format!("включить задачу планировщика '{}'", task));
    }
    let resp = match schtasks_change(task, "/ENABLE") {
        Ok(()) => HelperResponse::ok(format!("задача '{}' включена", task)),
        Err(e) => HelperResponse::err(e),
    };
    finish(store, "enable_startup_task", task, resp, None)
}

fn backup_path_for(value_name: &str) -> std::path::PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
    let dir = std::path::PathBuf::from(base).join("RustRam").join("autostart_backup");
    let _ = std::fs::create_dir_all(&dir);
    dir.join(value_name)
}

// ------------------------- cleanup tools -------------------------

pub fn run_cleanup_tool(store: &Store, tool: &str, dry_run: bool) -> ActionResult {
    let (exe, args) = match rustram_helper::cleanup_tool_command(tool) {
        Some(v) => v,
        None => return fail(format!("инструмент '{}' не входит в разрешённый список", tool)),
    };
    if dry_run {
        return dry(format!("запустить штатный инструмент: {} {}", exe, args.join(" ")));
    }
    let resp = invoke(&HelperRequest::RunCleanupTool {
        tool: tool.to_string(),
    });
    finish(store, "run_cleanup_tool", tool, resp, None)
}

// ------------------------- rollback -------------------------

pub fn undo_action(store: &Store, id: i64) -> ActionResult {
    let row = match store.get_action(id) {
        Ok(Some(r)) => r,
        Ok(None) => return fail(format!("запись журнала {} не найдена", id)),
        Err(e) => return fail(format!("ошибка чтения журнала: {}", e)),
    };
    if row.undone {
        return fail(format!("действие {} уже отменено", id));
    }
    if !row.ok {
        return fail(format!("действие {} не выполнялось успешно, отменять нечего", id));
    }
    let prev: serde_json::Value = row
        .prev_state
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);

    let resp = match row.action.as_str() {
        "stop_service" => invoke(&HelperRequest::StartService {
            name: row.target.clone(),
        }),
        "disable_service" | "enable_service" => match prev.get("start_type").and_then(|v| v.as_u64()) {
            Some(start_type) => invoke(&HelperRequest::RestoreServiceStartup {
                name: row.target.clone(),
                start_type: start_type as u32,
            }),
            None => return fail("в журнале нет прежнего типа запуска службы"),
        },
        "disable_autostart" | "delay_autostart" => {
            let hive = prev.get("hive").and_then(|v| v.as_str()).unwrap_or("");
            let key = prev.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let value_name = prev.get("value_name").and_then(|v| v.as_str()).unwrap_or("");
            let command = prev.get("command").and_then(|v| v.as_str()).unwrap_or("");
            if hive == "StartupDir" {
                let backup = backup_path_for(value_name);
                match std::fs::rename(&backup, command) {
                    Ok(()) => HelperResponse::ok("файл автозагрузки возвращён на место"),
                    Err(e) => HelperResponse::err(format!("не удалось вернуть файл: {}", e)),
                }
            } else {
                invoke(&HelperRequest::RestoreAutostart {
                    hive: hive.to_string(),
                    key: key.to_string(),
                    value_name: value_name.to_string(),
                    command: command.to_string(),
                })
            }
        }
        "disable_startup_task" => {
            let task = prev
                .get("task")
                .and_then(|v| v.as_str())
                .unwrap_or(&row.target)
                .to_string();
            match schtasks_change(&task, "/ENABLE") {
                Ok(()) => HelperResponse::ok(format!("задача '{}' включена", task)),
                Err(e) => HelperResponse::err(e),
            }
        }
        "suspend_process" => match (
            prev.get("pid").and_then(|v| v.as_u64()),
            prev.get("start_time").and_then(|v| v.as_u64()),
            prev.get("exe").and_then(|v| v.as_str()),
        ) {
            (Some(pid), Some(start), exe) => invoke(&HelperRequest::ResumeProcess {
                pid: pid as u32,
                expected_start_time: start,
                expected_exe: exe.map(|s| s.to_string()),
            }),
            _ => return fail("в журнале нет данных процесса для отката"),
        },
        other => {
            return fail(format!(
                "действие '{}' нельзя отменить автоматически: {}",
                other, row.detail
            ))
        }
    };

    let detail = format!("откат действия {}: {}", id, resp.message);
    let log_id = store
        .log_action("undo", &row.target, &detail, None, resp.ok)
        .ok();
    if resp.ok {
        let _ = store.mark_action_undone(id);
    }
    ActionResult {
        ok: resp.ok,
        dry_run: false,
        message: resp.message,
        log_id,
    }
}
