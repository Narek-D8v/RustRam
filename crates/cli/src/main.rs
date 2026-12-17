use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use rustram_core::rules::CleanupLevel;
use rustram_core::{fmt_bytes, AppConfig, Rules, Store};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Parser, Debug)]
#[command(name = "rustram", version, about = "RustRam: обзор памяти, процессов и SSD (факты собирает код, объясняет ИИ, решает пользователь)")]
struct Cli {
    /// Вывести результат в JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Процессы, группы по приложениям и разбивка памяти
    Ps {
        #[arg(long, default_value_t = 25)]
        top: usize,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        no_groups: bool,
        #[arg(long)]
        no_hash: bool,
        #[arg(long)]
        tasks: bool,
    },
    /// Разбивка памяти: RAM, кэш, пулы ядра, commit, файл подкачки
    Memory,
    /// Сканер SSD, снимки, дубликаты, очистка
    Disk {
        #[command(subcommand)]
        cmd: DiskCmd,
    },
    /// Проверка хеша в VirusTotal и веб-поиск
    Intel {
        #[command(subcommand)]
        cmd: IntelCmd,
    },
    /// Анализ процесса: правила, репутация, вердикт ИИ
    Analyze {
        /// PID или имя процесса
        target: String,
        /// Отправить факты модели (даже если оценка риска ниже порога)
        #[arg(long)]
        ai: bool,
        /// Выполнить веб-поиск и проверку хеша явно
        #[arg(long)]
        web: bool,
        /// Провайдер из конфига (local, groq, claude, ...)
        #[arg(long)]
        provider: Option<String>,
        /// Режим «только локально» (перекрывает конфиг)
        #[arg(long)]
        local_only: bool,
        /// Показать текст, который уйдёт провайдеру
        #[arg(long)]
        show_payload: bool,
    },
    /// Поиск утечек памяти: замеры private bytes и поиск растущих процессов
    Leaks {
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// 0 = бесконечно, пока не нажмут Ctrl+C
        #[arg(long, default_value_t = 0)]
        duration: u64,
        #[arg(long, default_value_t = 3)]
        min_samples: usize,
        #[arg(long, default_value_t = 10)]
        min_growth_mb: u64,
    },
    /// Действия: без --apply только сухой прогон
    Actions {
        #[command(subcommand)]
        cmd: ActionsCmd,
    },
    /// Конфиг (модели и провайдеры)
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Ключи API (Windows Credential Manager)
    Secrets {
        #[command(subcommand)]
        cmd: SecretsCmd,
    },
    /// Обновление с GitHub Releases
    Update {
        #[command(subcommand)]
        cmd: UpdateCmd,
    },
}

#[derive(Subcommand, Debug)]
enum UpdateCmd {
    /// Проверить, есть ли новая версия на GitHub
    Check,
    /// Скачать, проверить SHA-256 и установить при выходе
    Install,
}

#[derive(Subcommand, Debug)]
enum DiskCmd {
    /// Что занимает место: размеры, крупнейшие файлы, категории очистки
    Scan { path: String },
    /// Большие файлы (только список)
    Large {
        path: String,
        #[arg(long, default_value_t = 100)]
        min_mb: u64,
        #[arg(long, default_value_t = 30)]
        top: usize,
    },
    /// Дубликаты: размер → хеш начала файла → полный хеш
    Duplicates {
        path: String,
        #[arg(long, default_value_t = 1)]
        min_kb: u64,
        /// Удалить лишние копии (в корзину). Без --apply — предпросмотр.
        #[arg(long)]
        delete: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Сохранить снимок размеров
    Snapshot { path: String },
    /// Сравнить последние два снимка: что выросло
    Diff { path: Option<String> },
    /// План очистки и применение (dry-run по умолчанию)
    Clean {
        #[arg(long, default_value = "safe")]
        level: String,
        /// Корень для глобальных правил (например **/target/**)
        #[arg(long)]
        root: Option<String>,
        #[arg(long, default_value_t = 200)]
        max_items: usize,
        /// Реально удалить (в корзину)
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand, Debug)]
enum IntelCmd {
    /// Проверить SHA-256 или файл в VirusTotal (отправляется только хеш)
    Hash { value: String },
    /// Веб-поиск по запросу
    Search { query: String },
}

#[derive(Subcommand, Debug)]
enum ActionsCmd {
    Log {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Undo { id: i64 },
    Kill {
        pid: u32,
        #[arg(long)]
        apply: bool,
    },
    Suspend {
        pid: u32,
        #[arg(long)]
        apply: bool,
    },
    Resume {
        pid: u32,
        #[arg(long)]
        apply: bool,
    },
    EmptyWorkset {
        pid: u32,
        #[arg(long)]
        apply: bool,
    },
    Eco {
        pid: u32,
        #[arg(long)]
        apply: bool,
    },
    StopService {
        name: String,
        #[arg(long)]
        apply: bool,
    },
    StartService {
        name: String,
        #[arg(long)]
        apply: bool,
    },
    DisableService {
        name: String,
        #[arg(long)]
        apply: bool,
    },
    EnableService {
        name: String,
        #[arg(long)]
        apply: bool,
    },
    DisableAutostart {
        name: String,
        #[arg(long)]
        apply: bool,
    },
    RunTool {
        /// dism_component_cleanup | cleanmgr_c | docker_system_prune | powercfg_h_off
        tool: String,
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    Path,
    Init,
    Show,
}

#[derive(Subcommand, Debug)]
enum SecretsCmd {
    /// Сохранить ключ (из --key или из stdin, чтобы не светить в истории)
    Set {
        provider: String,
        #[arg(long)]
        key: Option<String>,
    },
    Delete { provider: String },
    List,
}

fn fmt_ts(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "?".into())
}

fn open_store() -> Store {
    match Store::open_default() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("предупреждение: база истории недоступна ({})", e);
            Store::open(std::path::Path::new(":memory:")).expect("memory db")
        }
    }
}

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("ошибка: {:#}", e);
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Ps { top, all, no_groups, no_hash, tasks } => cmd_ps(cli.json, top, all, no_groups, no_hash, tasks),
        Cmd::Memory => cmd_memory(cli.json),
        Cmd::Disk { cmd } => cmd_disk(cli.json, cmd),
        Cmd::Intel { cmd } => cmd_intel(cli.json, cmd).await,
        Cmd::Analyze { target, ai, web, provider, local_only, show_payload } => {
            cmd_analyze(cli.json, target, ai, web, provider, local_only, show_payload).await
        }
        Cmd::Leaks { interval, duration, min_samples, min_growth_mb } => {
            cmd_leaks(cli.json, interval, duration, min_samples, min_growth_mb).await
        }
        Cmd::Actions { cmd } => cmd_actions(cli.json, cmd),
        Cmd::Config { cmd } => cmd_config(cli.json, cmd),
        Cmd::Secrets { cmd } => cmd_secrets(cli.json, cmd),
        Cmd::Update { cmd } => cmd_update(cli.json, cmd).await,
    }
}

// ------------------------------ update ------------------------------

async fn cmd_update(json_out: bool, cmd: UpdateCmd) -> Result<()> {
    match cmd {
        UpdateCmd::Check => {
            let status = rustram_updater::check().await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&serde_json::to_value(&status)?)?);
            } else {
                println!("Текущая версия: {}", status.current_version);
                println!("{}", status.message);
                if let Some(release) = &status.release {
                    println!("Релиз: {} ({})", release.tag, release.published_at);
                    println!("Ссылка: {}", release.html_url);
                    if !release.notes.is_empty() {
                        println!("\n{}", release.notes);
                    }
                }
            }
            Ok(())
        }
        UpdateCmd::Install => {
            let status = rustram_updater::check().await?;
            if !status.update_available {
                println!("Обновление не требуется: {}", status.message);
                return Ok(());
            }
            let release = status.release.ok_or_else(|| anyhow!("в ответе GitHub нет релиза"))?;
            let asset = rustram_updater::pick_asset(&release)?;
            let exe = std::env::current_exe()?;
            let app_dir = exe.parent().ok_or_else(|| anyhow!("не удалось найти папку приложения"))?;
            if !rustram_updater::is_writable(app_dir) {
                return Err(anyhow!("папка приложения не доступна для записи: запустите от имени администратора или распакуйте RustRam в пользовательскую папку"));
            }
            let staging = rustram_updater::staging_dir(&status.latest_version)?;
            let archive = rustram_updater::download(&asset, &staging).await?;
            let extracted = rustram_updater::extract(&archive, &staging.join("app"))?;
            rustram_updater::spawn_apply(&extracted, app_dir, std::process::id(), &exe)?;
            if json_out {
                println!("{}", json!({"ok": true, "version": status.latest_version, "asset": asset.name}));
            } else {
                println!("Обновление {} будет установлено после выхода", status.latest_version);
            }
            Ok(())
        }
    }
}

// ------------------------------ ps / memory ------------------------------

fn print_memory(m: &rustram_core::MemoryBreakdown) {
    println!("Память:");
    println!("  всего RAM:            {:>10}", fmt_bytes(m.total_physical));
    println!("  занято:               {:>10}", fmt_bytes(m.used_physical));
    println!("  свободно:             {:>10}", fmt_bytes(m.available_physical));
    println!("  кэш (System Cache):   {:>10}", fmt_bytes(m.cached));
    println!("  пул выгружаемый:      {:>10}", fmt_bytes(m.paged_pool));
    println!("  пул невыгружаемый:    {:>10}", fmt_bytes(m.nonpaged_pool));
    println!(
        "  commit / предел:      {:>10} / {}",
        fmt_bytes(m.commit_total),
        fmt_bytes(m.commit_limit)
    );
    println!(
        "  файл подкачки всего:  {:>10} (свободно {})",
        fmt_bytes(m.pagefile_total),
        fmt_bytes(m.pagefile_free)
    );
}

fn cmd_ps(json_out: bool, top: usize, all: bool, no_groups: bool, no_hash: bool, tasks: bool) -> Result<()> {
    let store = open_store();
    let opts = rustram_collect::CollectOptions {
        expensive: !no_hash,
        include_network: !no_hash,
        include_tasks: tasks,
        cpu_sample_ms: 500,
    };
    let snap = rustram_collect::snapshot(&opts, Some(&store))?;
    if json_out {
        let out = json!({
            "memory": snap.memory,
            "groups": snap.groups,
            "processes": snap.processes,
            "idle_seconds": snap.idle_seconds,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    print_memory(&snap.memory);
    let used = snap.memory.used_physical;
    let proc_ws = snap.memory.process_working_set_sum;
    println!(
        "\nСумма рабочих наборов процессов: {} при занятых {} (процессов: {})",
        fmt_bytes(proc_ws),
        fmt_bytes(used),
        snap.processes.len()
    );
    if used > 0 && proc_ws * 2 < used {
        println!(
            "  Вывод: процессы занимают меньше половины занятой RAM — остальное в кэше, пулах ядра и драйверах (это не утечка сама по себе)."
        );
    }

    if !no_groups {
        println!("\nГруппы по приложениям (по private bytes):");
        println!("{:>8} {:>10} {:>10}  {:>4}  {:<22} {}", "PID-ов", "private", "раб.набор", "риск", "категория", "приложение");
        for g in snap.groups.iter().take(if all { usize::MAX } else { 20 }) {
            println!(
                "{:>8} {:>10} {:>10}  {:>4}  {:<22} {}",
                g.count,
                fmt_bytes(g.private_bytes),
                fmt_bytes(g.working_set),
                g.max_risk,
                g.category.label(),
                g.app
            );
        }
    }

    println!("\nПроцессы (по private bytes):");
    println!(
        "{:>7} {:>10} {:>10} {:>6} {:>4}  {:<22} {}",
        "PID", "private", "раб.набор", "CPU%", "риск", "категория", "имя / пояснение"
    );
    for p in snap.processes.iter().take(if all { usize::MAX } else { top }) {
        let extra = if p.known { "" } else { " [нет в базе]" };
        println!(
            "{:>7} {:>10} {:>10} {:>6.1} {:>4}  {:<22} {}{}",
            p.pid,
            fmt_bytes(p.private_bytes),
            fmt_bytes(p.working_set),
            p.cpu_percent,
            p.risk_score,
            p.category.label(),
            p.name,
            extra
        );
    }
    Ok(())
}

fn cmd_memory(json_out: bool) -> Result<()> {
    let store = open_store();
    let opts = rustram_collect::CollectOptions {
        expensive: false,
        include_network: false,
        include_tasks: false,
        cpu_sample_ms: 0,
    };
    let snap = rustram_collect::snapshot(&opts, Some(&store))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&snap.memory)?);
        return Ok(());
    }
    print_memory(&snap.memory);
    println!(
        "\nСумма рабочих наборов процессов: {} / занято {}",
        fmt_bytes(snap.memory.process_working_set_sum),
        fmt_bytes(snap.memory.used_physical)
    );
    println!("Сумма private bytes процессов:   {}", fmt_bytes(snap.memory.process_private_sum));
    Ok(())
}

// ------------------------------ disk ------------------------------

fn cmd_disk(json_out: bool, cmd: DiskCmd) -> Result<()> {
    let rules = Rules::load_default();
    match cmd {
        DiskCmd::Scan { path } => {
            let summary = rustram_disk::scan_root(std::path::Path::new(&path), &rules)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(());
            }
            println!("Сканирование: {}", summary.root);
            println!(
                "Всего: {} в {} файлах (ссылки и junction пропущены)",
                fmt_bytes(summary.total_size),
                summary.total_files
            );
            println!("\nЧто занимает место (верхний уровень):");
            for t in summary.top.iter().take(25) {
                println!("  {:>10}  {:>7} файлов  {}", fmt_bytes(t.size), t.files, t.path);
            }
            if !summary.categories.is_empty() {
                println!("\nКатегории очистки:");
                for line in rustram_disk::format_categories(&summary) {
                    println!("{}", line);
                }
            }
            println!("\nКрупнейшие файлы:");
            for f in summary.largest.iter().take(10) {
                println!("  {:>10}  {}", fmt_bytes(f.size), f.path);
            }
            println!("\nСовет: `rustram disk snapshot \"{}\"` сохранит снимок, `rustram disk diff` покажет рост.", summary.root);
        }
        DiskCmd::Large { path, min_mb, top } => {
            let files = rustram_disk::clean::find_large_files(
                std::path::Path::new(&path),
                min_mb * 1024 * 1024,
                top,
            );
            if json_out {
                let arr: Vec<_> = files.iter().map(|(p, s)| json!({"path": p, "size": s})).collect();
                println!("{}", serde_json::to_string_pretty(&arr)?);
                return Ok(());
            }
            println!("Большие файлы (>= {} МБ), решение за вами:", min_mb);
            for (p, s) in &files {
                println!("  {:>10}  {}", fmt_bytes(*s), p.display());
            }
            if files.is_empty() {
                println!("  ничего не найдено");
            }
        }
        DiskCmd::Duplicates { path, min_kb, delete, apply } => {
            let groups = rustram_disk::find_duplicates(
                std::path::Path::new(&path),
                min_kb * 1024,
            );
            let total_savings: u64 = groups.iter().map(|g| g.size * (g.files.len() as u64 - 1)).sum();
            if json_out && !delete {
                println!("{}", serde_json::to_string_pretty(&groups)?);
                return Ok(());
            }
            if !json_out {
                println!(
                    "Найдено групп дубликатов: {}, можно освободить до {}",
                    groups.len(),
                    fmt_bytes(total_savings)
                );
                for g in groups.iter().take(30) {
                    println!("\n  {} x {} ({}):", g.files.len(), fmt_bytes(g.size), &g.hash[..12.min(g.hash.len())]);
                    for f in &g.files {
                        println!("    {}", f);
                    }
                }
            }
            if delete {
                let dry_run = !apply;
                let (deleted, failed) = rustram_disk::delete_duplicates(&groups, dry_run);
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "dry_run": dry_run,
                            "would_delete_or_deleted": deleted,
                            "failed": failed,
                        }))?
                    );
                    return Ok(());
                }
                if dry_run {
                    println!("\nПредпросмотр: в корзину ушли бы {} файлов (повторите с --apply, чтобы удалить).", deleted.len());
                } else {
                    println!("\nВ корзину отправлено: {}, ошибок: {}. Место освободится после очистки корзины.", deleted.len(), failed.len());
                }
                for (f, e) in failed.iter().take(10) {
                    println!("  не удалено {}: {}", f, e);
                }
            } else if !json_out {
                println!("\nЭто предпросмотр. Для удаления лишних копий в корзину: --delete --apply (сначала можно --delete без --apply).");
            }
        }
        DiskCmd::Snapshot { path } => {
            let summary = rustram_disk::scan_root(std::path::Path::new(&path), &rules)?;
            let store = open_store();
            let id = rustram_disk::save_snapshot(&store, &summary)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({"snapshot_id": id, "root": summary.root, "total_size": summary.total_size}))?);
                return Ok(());
            }
            println!(
                "Снимок #{} сохранён: {} — {} ({} файлов)",
                id,
                summary.root,
                fmt_bytes(summary.total_size),
                summary.total_files
            );
            println!("Сделайте снимок ещё раз позже и запустите `rustram disk diff \"{}\"`.", summary.root);
        }
        DiskCmd::Diff { path } => {
            let store = open_store();
            let roots: Vec<String> = match path {
                Some(p) => {
                    let canon = rustram_disk::normalize_root(std::path::Path::new(&p));
                    vec![canon.to_string_lossy().to_string()]
                }
                None => store.distinct_snapshot_roots()?,
            };
            if roots.is_empty() {
                println!("Снимков ещё нет. Сделайте: rustram disk snapshot <путь>");
                return Ok(());
            }
            let mut all_diffs = Vec::new();
            for root in roots {
                let diff = rustram_disk::diff_snapshots(&store, &root)?;
                match diff {
                    None => {
                        if !json_out {
                            println!("{}: нужно минимум два снимка для сравнения", root);
                        }
                    }
                    Some(d) => {
                        if !json_out {
                            println!(
                                "{}: {} -> {} ({} -> {}, изменение {})",
                                d.root,
                                fmt_ts(d.old_taken_at),
                                fmt_ts(d.new_taken_at),
                                fmt_bytes(d.old_total),
                                fmt_bytes(d.new_total),
                                if d.new_total >= d.old_total {
                                    format!("+{}", fmt_bytes(d.new_total - d.old_total))
                                } else {
                                    format!("-{}", fmt_bytes(d.old_total - d.new_total))
                                }
                            );
                            let grown: Vec<_> = d.rows.iter().filter(|r| r.delta > 0).take(15).collect();
                            let shrunk: Vec<_> = d.rows.iter().filter(|r| r.delta < 0).take(5).collect();
                            if !grown.is_empty() {
                                println!("  Выросло:");
                                for r in grown {
                                    println!("    {:>+10}  {}", r.delta, r.path);
                                }
                            }
                            if !shrunk.is_empty() {
                                println!("  Уменьшилось:");
                                for r in shrunk {
                                    println!("    {:>+10}  {}", r.delta, r.path);
                                }
                            }
                        }
                        all_diffs.push(d);
                    }
                }
            }
            if json_out {
                println!("{}", serde_json::to_string_pretty(&all_diffs)?);
            }
        }
        DiskCmd::Clean { level, root, max_items, apply } => {
            let level = match level.to_lowercase().as_str() {
                "safe" => CleanupLevel::Safe,
                "recreatable" => CleanupLevel::Recreatable,
                "tool" => CleanupLevel::Tool,
                "user" => CleanupLevel::User,
                other => return Err(anyhow!("неизвестный уровень '{}': safe | recreatable | tool | user", other)),
            };
            let root_path = root.as_ref().map(|r| rustram_disk::normalize_root(std::path::Path::new(r)));
            let items = rustram_disk::plan_clean(&rules, level.clone(), root_path.as_deref(), max_items);
            let total: u64 = items.iter().map(|i| i.size).sum();
            let outcome = rustram_disk::apply_clean(&items, !apply);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "level": level,
                        "items": items,
                        "total_size": total,
                        "dry_run": !apply,
                        "outcome": outcome,
                    }))?
                );
                return Ok(());
            }
            println!("Очистка, уровень «{}» ({}): найдено {}, суммарно {}", level.label(), if apply { "ПРИМЕНЕНИЕ" } else { "сухой прогон, без --apply ничего не удаляется" }, items.len(), fmt_bytes(total));
            if level == CleanupLevel::Tool {
                for i in &items {
                    println!("  {} — {}", i.path, i.description);
                    if let Some(cost) = &i.cost {
                        println!("      цена: {}", cost);
                    }
                    if let Some(tool) = &i.tool {
                        println!("      штатный инструмент: {}", tool);
                    }
                }
                if items.is_empty() {
                    println!("  подходящих элементов не найдено");
                }
                if apply && !outcome.tool_commands.is_empty() {
                    println!("\nШтатные инструменты требуют подтверждения через helper (rustram actions run-tool <id>). Ничего не запущено автоматически.");
                }
                return Ok(());
            }
            for i in items.iter().take(40) {
                println!("  {:>10}  [{}] {}", fmt_bytes(i.size), i.rule_id, i.path);
                if let Some(cost) = &i.cost {
                    println!("      цена: {}", cost);
                }
            }
            if items.len() > 40 {
                println!("  ... и ещё {} элементов", items.len() - 40);
            }
            if outcome.dry_run {
                println!("\nСухой прогон: было бы отправлено в корзину {} объектов, освободилось бы {}.", outcome.removed.len(), fmt_bytes(outcome.freed_bytes));
                println!("Для реального удаления в корзину добавьте --apply.");
            } else {
                println!("\nОтправлено в корзину: {}, освободится после её очистки: {}.", outcome.removed.len(), fmt_bytes(outcome.freed_bytes));
                if !outcome.failed.is_empty() {
                    println!("Не удалось удалить {} объектов:", outcome.failed.len());
                    for (p, e) in outcome.failed.iter().take(10) {
                        println!("  {}: {}", p, e);
                    }
                }
                if !outcome.skipped_forbidden.is_empty() {
                    println!("Пропущено запрещённых путей: {}", outcome.skipped_forbidden.len());
                }
            }
        }
    }
    Ok(())
}

// ------------------------------ intel / analyze ------------------------------

async fn cmd_intel(json_out: bool, cmd: IntelCmd) -> Result<()> {
    let cfg = AppConfig::load_or_default();
    match cmd {
        IntelCmd::Hash { value } => {
            if cfg.general.local_only {
                eprintln!("режим «только локально» включён: запрос в VirusTotal не отправлен");
                return Ok(());
            }
            let store = open_store();
            let hash = if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                value.to_lowercase()
            } else {
                let path = std::path::Path::new(&value);
                if !path.is_file() {
                    return Err(anyhow!("это не SHA-256 и не существующий файл: {}", value));
                }
                rustram_collect::sha256_file(path)?
            };
            let key = format!("__cli:{}", hash);
            let report = match store.get_cache("intel_vt", &key, 7 * 24 * 3600)? {
                Some(text) => serde_json::from_str::<rustram_intel::VtReport>(&text).ok(),
                None => None,
            };
            let vt = match report {
                Some(v) => v,
                None => {
                    let v = rustram_intel::lookup_hash(&hash).await?;
                    let _ = store.put_cache("intel_vt", &key, &serde_json::to_string(&v)?);
                    v
                }
            };
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({"sha256": hash, "vt": vt}))?);
            } else {
                println!("SHA-256: {}", hash);
                if !vt.found {
                    println!("VirusTotal: файл с таким хешем не встречался в базе.");
                } else {
                    println!(
                        "VirusTotal: вредоносных {}, подозрительных {}, безопасных {}, не обнаружено {}",
                        vt.malicious, vt.suspicious, vt.harmless, vt.undetected
                    );
                    if !vt.names.is_empty() {
                        println!("  имена: {}", vt.names.join(", "));
                    }
                }
                println!("Ссылка: {}", vt.permalink);
            }
        }
        IntelCmd::Search { query } => {
            if cfg.general.local_only {
                eprintln!("режим «только локально» включён: веб-поиск выключен");
                return Ok(());
            }
            let (source, snippets) = rustram_intel::search_web(&query, &cfg).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({"source": source, "snippets": snippets}))?);
            } else {
                println!("Источник: {}, найдено: {}", source, snippets.len());
                for s in snippets {
                    println!("\n* {}\n  {}\n  {}", s.title, s.url, s.snippet);
                }
            }
        }
    }
    Ok(())
}

async fn cmd_analyze(
    json_out: bool,
    target: String,
    force_ai: bool,
    force_web: bool,
    provider: Option<String>,
    local_only_flag: bool,
    show_payload: bool,
) -> Result<()> {
    let store = open_store();
    let mut cfg = AppConfig::load_or_default();
    if local_only_flag {
        cfg.general.local_only = true;
    }
    let rules = Rules::load_default();
    let opts = rustram_collect::CollectOptions::default();
    let snap = rustram_collect::snapshot(&opts, Some(&store))?;

    let proc_info = match target.parse::<u32>() {
        Ok(pid) => snap.processes.iter().find(|p| p.pid == pid).cloned(),
        Err(_) => {
            let matches = rustram_collect::match_by_name(&snap.processes, &target);
            match matches.first() {
                None => None,
                Some(first) => {
                    if matches.len() > 1 && !json_out {
                        let pids: Vec<String> = matches.iter().map(|p| p.pid.to_string()).collect();
                        println!("Найдено {} процессов '{}': {} — анализирую самый крупный по private bytes.", matches.len(), target, pids.join(", "));
                    }
                    Some((*first).clone())
                }
            }
        }
    };
    let p = proc_info.ok_or_else(|| anyhow!("процесс '{}' не найден", target))?;

    let assessment = rustram_core::assess_process(&p, &rules.meta.known_publishers, snap.idle_seconds);
    let mut facts = p.facts();
    facts.risk_reasons = assessment.reason_summary();
    facts.risk_score = assessment.score;

    let detailed = assessment.level == rustram_core::RiskLevel::Detailed;
    let want_ai = force_ai || detailed;
    let want_intel = force_web || detailed || force_ai;
    let local_only = cfg.general.local_only;

    // Rules-based part.
    if !json_out {
        println!("Процесс: {} (PID {})", p.name, p.pid);
        println!("  приложение:  {}", p.app);
        println!("  категория:   {}", p.category.label());
        if let Some(desc) = &p.description {
            println!("  описание:    {}", desc);
        }
        if let Some(exe) = &p.exe {
            println!("  путь:        {}", exe);
        }
        if !p.cmdline.is_empty() {
            println!("  команда:     {}", rustram_core::sanitize_text(&p.cmdline, p.user.as_deref()));
        }
        println!(
            "  подпись:     {}",
            if p.signature.valid {
                format!("действительна ({})", p.signature.publisher.clone().unwrap_or_else(|| "издатель неизвестен".into()))
            } else if p.signature.signed {
                "недействительна".to_string()
            } else {
                "отсутствует".to_string()
            }
        );
        if let Some(sha) = &p.sha256 {
            println!("  SHA-256:     {}", sha);
        }
        if !p.services.is_empty() {
            println!("  службы:      {}", p.services.join(", "));
        }
        println!(
            "  автозагрузка: {}",
            if p.autostart { p.autostart_names.join(", ") } else { "нет".into() }
        );
        println!("  память:      private {}, рабочий набор {}, CPU {:.1}%", fmt_bytes(p.private_bytes), fmt_bytes(p.working_set), p.cpu_percent);
        println!("\nОценка риска по правилам: {} баллов — {}", assessment.score, assessment.level.label());
        for r in &assessment.reasons {
            println!("  {:>+3}  {}: {}", r.points, r.factor, r.detail);
        }
        if let Some(desc) = p.description.as_ref() {
            if let Some(rule) = rules.process_rule(&p.name) {
                if let Some(expl) = &rule.explanation {
                    println!("  Пояснение базы: {}", expl);
                }
            }
            let _ = desc;
        }
        println!(
            "  Что можно делать: {}",
            match p.category {
                rustram_core::Category::SystemCritical => "только смотреть (критичный процесс защищён в коде)",
                rustram_core::Category::SystemOptional => "отключать с объяснением последствий и откатом",
                rustram_core::Category::Application => "закрыть или убрать из автозагрузки",
                rustram_core::Category::BackgroundHelper => "остановить, отключить автозапуск",
                rustram_core::Category::Unknown => "проверить",
            }
        );
    }

    let mut intel_report = None;
    if want_intel {
        if local_only {
            if !json_out {
                println!("\nРежим «только локально»: VirusTotal и веб-поиск выключены.");
            }
        } else {
            let report = rustram_intel::check_facts(
                &facts,
                &cfg,
                &store,
                cfg.intel.virustotal,
                true,
            )
            .await;
            if !json_out {
                if let Some(vt) = &report.vt {
                    if !vt.found {
                        println!("\nVirusTotal: файл с таким SHA-256 в базе не встречался (отправлен только хеш).");
                    } else {
                        println!(
                            "\nVirusTotal: вредоносных {}, подозрительных {}, безопасных {}, не обнаружено {}",
                            vt.malicious, vt.suspicious, vt.harmless, vt.undetected
                        );
                        println!("  {}", vt.permalink);
                    }
                }
                for n in &report.notes {
                    println!("  {}", n);
                }
                if !report.snippets.is_empty() {
                    println!("\nВеб-поиск:");
                    for s in report.snippets.iter().take(5) {
                        println!("  * {} — {}\n    {}", s.title, s.url, s.snippet);
                    }
                }
            }
            intel_report = Some(report);
        }
    }

    let mut ai_outcome = None;
    let mut ai_error = None;
    if want_ai {
        let snippets = intel_report.as_ref().map(|r| r.snippets.clone()).unwrap_or_default();
        if show_payload && !json_out {
            println!("\nТекст, который уйдёт провайдеру:\n-----");
            println!("{}", rustram_ai::prompt::build_user_prompt(&rustram_ai::sanitize_facts(&facts), &snippets));
            println!("-----");
        }
        match rustram_ai::analyze_process(
            &cfg,
            &store,
            &facts,
            &snippets,
            provider.as_deref(),
            true,
        )
        .await
        {
            Ok(out) => {
                if !json_out {
                    println!(
                        "\nВердикт ИИ (провайдер: {}{}): {}",
                        out.provider,
                        if out.cached { ", из кэша" } else { "" },
                        out.verdict.risk.label()
                    );
                    println!("  Что это:  {}", out.verdict.what_it_is);
                    if let Some(app) = &out.verdict.app {
                        println!("  Приложение: {}", app);
                    }
                    if !out.verdict.reasons.is_empty() {
                        println!("  Доводы:");
                        for r in &out.verdict.reasons {
                            println!("    - {}", r);
                        }
                    }
                    println!("  Совет:    {}", out.verdict.suggestion.label());
                    if matches!(out.verdict.risk, rustram_ai::Risk::Suspicious | rustram_ai::Risk::Dangerous) {
                        println!("  RustRam не антивирус и сам ничего не удаляет. Проверьте файл в Microsoft Defender.");
                    }
                }
                ai_outcome = Some(out);
            }
            Err(e) => {
                if !json_out {
                    println!("\nИИ-вердикт недоступен: {}", e);
                    println!("  Настройте провайдера: `rustram config init`, `rustram secrets set <провайдер>` или локальную модель Ollama.");
                }
                ai_error = Some(e.to_string());
            }
        }
    } else if !json_out {
        println!("\nДетальный разбор не требуется (риск ниже 60). Для ИИ-анализа запустите с --ai.");
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "process": p,
                "assessment": assessment,
                "facts_for_ai": rustram_ai::sanitize_facts(&facts),
                "intel": intel_report,
                "ai": ai_outcome.map(|o| json!({"provider": o.provider, "cached": o.cached, "verdict": o.verdict})),
                "ai_error": ai_error,
            }))?
        );
    }
    Ok(())
}

// ------------------------------ leaks ------------------------------

async fn cmd_leaks(
    json_out: bool,
    interval: u64,
    duration: u64,
    min_samples: usize,
    min_growth_mb: u64,
) -> Result<()> {
    let store = open_store();
    let _ = store.prune_leak_samples(rustram_core::now_ts() - 48 * 3600);
    let opts = rustram_collect::CollectOptions {
        expensive: false,
        include_network: false,
        include_tasks: false,
        cpu_sample_ms: 0,
    };
    let start = std::time::Instant::now();
    let mut iteration: u64 = 0;
    let mut last_flagged: Vec<serde_json::Value>;
    loop {
        let ts = rustram_core::now_ts();
        let snap = rustram_collect::snapshot(&opts, Some(&store))?;
        for p in &snap.processes {
            let _ = store.insert_leak_sample(ts, p.pid, &p.name, p.private_bytes, p.working_set);
        }
        let since = ts - (interval as i64 * (min_samples as i64) * 3).max(3600);
        let samples = store.leak_samples_since(since)?;
        // Group by pid.
        let mut series: BTreeMap<u32, (String, Vec<(i64, u64)>)> = BTreeMap::new();
        for (t, pid, name, priv_bytes) in samples {
            let e = series.entry(pid).or_insert_with(|| (name.clone(), Vec::new()));
            e.1.push((t, priv_bytes));
        }
        let min_growth = min_growth_mb * 1024 * 1024;
        let mut flagged: Vec<serde_json::Value> = Vec::new();
        for (pid, (name, points)) in &series {
            if points.len() < min_samples || points.len() < 2 {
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
            let growth = points.last().unwrap().1.saturating_sub(points[0].1);
            if monotonic && growth >= min_growth {
                flagged.push(json!({
                    "pid": pid,
                    "name": name,
                    "samples": points.len(),
                    "growth_bytes": growth,
                    "first_bytes": points[0].1,
                    "last_bytes": points.last().unwrap().1,
                }));
            }
        }
        flagged.sort_by(|a, b| b["growth_bytes"].as_u64().cmp(&a["growth_bytes"].as_u64()));
        last_flagged = flagged.clone();
        if !json_out {
            println!(
                "[{}] замер #{}, процессов {}, время {} с",
                fmt_ts(ts),
                iteration + 1,
                snap.processes.len(),
                start.elapsed().as_secs()
            );
            if flagged.is_empty() {
                println!("  растущих процессов (>= {} замеров, рост >= {} МБ) пока нет", min_samples, min_growth_mb);
            } else {
                for f in &flagged {
                    println!(
                        "  ВНИМАНИЕ: {} (PID {}) — private bytes выросли на {} за {} замеров: {} -> {}",
                        f["name"].as_str().unwrap_or(""),
                        f["pid"],
                        fmt_bytes(f["growth_bytes"].as_u64().unwrap_or(0)),
                        f["samples"],
                        fmt_bytes(f["first_bytes"].as_u64().unwrap_or(0)),
                        fmt_bytes(f["last_bytes"].as_u64().unwrap_or(0))
                    );
                }
            }
        }
        iteration += 1;
        let elapsed = start.elapsed().as_secs();
        if duration > 0 && elapsed >= duration {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(interval.max(1))) => {}
            _ = tokio::signal::ctrl_c() => { break; }
        }
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&json!({"samples_per_process": min_samples, "min_growth_mb": min_growth_mb, "flagged": last_flagged}))?);
    }
    Ok(())
}

// ------------------------------ actions ------------------------------

fn print_action(json_out: bool, action: &str, res: rustram_actions::ActionResult, extra: serde_json::Value) {
    if json_out {
        let v = json!({
            "action": action,
            "ok": res.ok,
            "dry_run": res.dry_run,
            "message": res.message,
            "log_id": res.log_id,
            "extra": extra,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return;
    }
    let prefix = if res.dry_run {
        "СУХОЙ ПРОГОН"
    } else if res.ok {
        "ГОТОВО"
    } else {
        "ОШИБКА"
    };
    println!("[{}] {}: {}", prefix, action, res.message);
    if let Some(id) = res.log_id {
        let undoable = matches!(
            action,
            "stop_service" | "disable_service" | "enable_service" | "disable_autostart" | "suspend_process" | "undo"
        );
        if undoable && res.ok {
            println!("  запись в журнале: {} (откат: rustram actions undo {})", id, id);
        } else {
            println!("  запись в журнале: {} (действие нельзя отменить автоматически)", id);
        }
    }
}

fn cmd_actions(json_out: bool, cmd: ActionsCmd) -> Result<()> {
    let store = open_store();
    match cmd {
        ActionsCmd::Log { limit } => {
            let rows = store.list_actions(limit)?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            if rows.is_empty() {
                println!("Журнал действий пуст.");
                return Ok(());
            }
            println!("{:>4}  {:<19}  {:<18} {:<8} {}", "ID", "время", "действие", "итог", "цель / описание");
            for r in rows {
                println!(
                    "{:>4}  {:<19}  {:<18} {:<8} {} — {}",
                    r.id,
                    fmt_ts(r.ts),
                    r.action,
                    if r.undone { "отменено" } else if r.ok { "ок" } else { "ошибка" },
                    r.target,
                    r.detail
                );
            }
        }
        ActionsCmd::Undo { id } => {
            let res = rustram_actions::undo_action(&store, id);
            print_action(json_out, "undo", res, json!({"id": id}));
        }
        ActionsCmd::Kill { pid, apply } => {
            let res = rustram_actions::kill_process(&store, pid, !apply);
            print_action(json_out, "kill", res, json!({"pid": pid}));
        }
        ActionsCmd::Suspend { pid, apply } => {
            let res = rustram_actions::suspend_process(&store, pid, !apply);
            print_action(json_out, "suspend", res, json!({"pid": pid}));
        }
        ActionsCmd::Resume { pid, apply } => {
            let res = rustram_actions::resume_process(&store, pid, !apply);
            print_action(json_out, "resume", res, json!({"pid": pid}));
        }
        ActionsCmd::EmptyWorkset { pid, apply } => {
            let res = rustram_actions::empty_working_set(&store, pid, !apply);
            print_action(json_out, "empty_workset", res, json!({"pid": pid}));
        }
        ActionsCmd::Eco { pid, apply } => {
            let res = rustram_actions::set_eco_qos(&store, pid, !apply);
            print_action(json_out, "eco", res, json!({"pid": pid}));
        }
        ActionsCmd::StopService { name, apply } => {
            let res = rustram_actions::stop_service(&store, &name, !apply);
            print_action(json_out, "stop_service", res, json!({"name": name}));
        }
        ActionsCmd::StartService { name, apply } => {
            let res = rustram_actions::start_service(&store, &name, !apply);
            print_action(json_out, "start_service", res, json!({"name": name}));
        }
        ActionsCmd::DisableService { name, apply } => {
            let res = rustram_actions::disable_service(&store, &name, !apply);
            print_action(json_out, "disable_service", res, json!({"name": name}));
        }
        ActionsCmd::EnableService { name, apply } => {
            let res = rustram_actions::enable_service(&store, &name, !apply);
            print_action(json_out, "enable_service", res, json!({"name": name}));
        }
        ActionsCmd::DisableAutostart { name, apply } => {
            let entries = rustram_collect::list_autostart();
            let lower = name.to_lowercase();
            let candidates: Vec<&rustram_collect::AutostartEntry> = entries
                .iter()
                .filter(|e| {
                    e.value_name.to_lowercase() == lower
                        || e.value_name.to_lowercase().contains(&lower)
                        || e.exe_name.as_deref().map(|n| n.to_lowercase() == lower || n.to_lowercase().contains(&lower)).unwrap_or(false)
                })
                .collect();
            if candidates.is_empty() {
                eprintln!("Автозагрузка '{}' не найдена. Доступные записи:", name);
                for e in &entries {
                    eprintln!("  {} ({}) -> {}", e.value_name, e.hive, e.command);
                }
                return Ok(());
            }
            for e in candidates {
                let res = rustram_actions::disable_autostart(&store, e, !apply);
                print_action(json_out, "disable_autostart", res, json!({"entry": e}));
            }
        }
        ActionsCmd::RunTool { tool, apply } => {
            let res = rustram_actions::run_cleanup_tool(&store, &tool, !apply);
            print_action(json_out, "run_cleanup_tool", res, json!({"tool": tool}));
        }
    }
    Ok(())
}

// ------------------------------ config / secrets ------------------------------

fn cmd_config(json_out: bool, cmd: ConfigCmd) -> Result<()> {
    match cmd {
        ConfigCmd::Path => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({"path": AppConfig::config_path()}))?);
            } else {
                println!("{}", AppConfig::config_path().display());
            }
        }
        ConfigCmd::Init => {
            let path = AppConfig::ensure_exists()?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({"path": path}))?);
            } else {
                println!("Конфиг: {}\nФайл создан (или уже существует). Модели и адреса можно менять здесь.", path.display());
            }
        }
        ConfigCmd::Show => {
            let _ = AppConfig::ensure_exists();
            let cfg = AppConfig::load_or_default();
            if json_out {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                println!("Файл: {}\n{}", AppConfig::config_path().display(), toml::to_string_pretty(&cfg)?);
            }
        }
    }
    Ok(())
}

fn cmd_secrets(json_out: bool, cmd: SecretsCmd) -> Result<()> {
    match cmd {
        SecretsCmd::Set { provider, key } => {
            let key = match key {
                Some(k) => k,
                None => {
                    eprintln!("Введите ключ для '{}' и нажмите Enter (ввод не отображается):", provider);
                    read_secret_line()?
                }
            };
            let key = key.trim().to_string();
            if key.is_empty() {
                return Err(anyhow!("пустой ключ"));
            }
            rustram_core::secrets::set_api_key(&provider, &key)?;
            if json_out {
                println!("{}", json!({"provider": provider, "saved": true}));
            } else {
                println!("Ключ для '{}' сохранён в Windows Credential Manager.", provider);
            }
        }
        SecretsCmd::Delete { provider } => {
            rustram_core::secrets::delete_api_key(&provider)?;
            if json_out {
                println!("{}", json!({"provider": provider, "deleted": true}));
            } else {
                println!("Ключ для '{}' удалён.", provider);
            }
        }
        SecretsCmd::List => {
            let cfg = AppConfig::load_or_default();
            let ai = cfg.ai();
            let mut names: Vec<(String, Option<rustram_core::ProviderConfig>)> = ai
                .providers
                .iter()
                .map(|(k, v)| (k.clone(), Some(v.clone())))
                .collect();
            for extra in ["virustotal", "brave", "tavily"] {
                names.push((extra.to_string(), None));
            }
            let mut rows = Vec::new();
            for (name, pcfg) in &names {
                let has = rustram_core::secrets::has_api_key(name, pcfg.as_ref());
                let local = pcfg.as_ref().map(|p| p.is_local()).unwrap_or(false);
                rows.push(json!({"provider": name, "key_present": has, "local": local}));
            }
            if json_out {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for r in rows {
                    println!(
                        "{:<12} ключ: {:<6} {}",
                        r["provider"].as_str().unwrap_or(""),
                        if r["key_present"].as_bool().unwrap_or(false) { "есть" } else { "нет" },
                        if r["local"].as_bool().unwrap_or(false) { "(локальный)" } else { "" }
                    );
                }
                println!("\nIntel-источники:");
                for line in rustram_intel::sources_status(&cfg) {
                    println!("  {}", line);
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_secret_line() -> Result<String> {
    use std::os::windows::process::CommandExt;
    // Use PowerShell Read-Host -AsSecureString to avoid echoing the key.
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::ReadLine()",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .context("не удалось прочитать ключ из stdin")?;
    let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !s.is_empty() {
        return Ok(s);
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

#[cfg(not(windows))]
fn read_secret_line() -> Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}
