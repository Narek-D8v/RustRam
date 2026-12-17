# RustRam

Локальная программа для Windows 10/11: показывает, куда уходит оперативная память, какие процессы вызывают подозрение и что занимает SSD.

Главный принцип: **факты собирает код, объясняет ИИ, решает пользователь**. ИИ ничего не завершает и не удаляет сам.

Документ с архитектурой и планом: [RustRam.md](RustRam.md).

## Структура

```
Cargo.toml            workspace
crates/
  core/               модели, категории процессов, правила риска, защищённые списки,
                      санитизация, конфиг, ключи API (keyring), SQLite-хранилище
  collect/            процессы, память (RAM/кэш/пулы/commit), подписи WinVerifyTrust,
                      SHA-256, службы, TCP-соединения, автозагрузка, задачи, группировка
  disk/               сканер SSD, категории очистки, снимки и diff, дубликаты (3 шага),
                      план очистки, корзина, dry-run
  ai/                 адаптеры OpenAI-совместимый и Anthropic, промпты, строгая проверка
                      вердикта по JSON-схеме, кэш ответов, санитизация, пакетный анализ
  intel/              VirusTotal по SHA-256 (только хеш), Brave / Tavily / SearXNG, кэш
  helper/             elevated-процесс (rustram-helper.exe) с фиксированным протоколом
  actions/            журнал, dry-run, откат служб/автозагрузки, повторная сверка PID
  cli/                бинарник rustram
app/
  src-tauri/          Tauri 2 приложение (rustram-app)
  ui/                 интерфейс (HTML/CSS/JS, без сборщика)
rules/
  processes.toml      база известных процессов и издателей
  cleanup.toml        правила очистки по уровням
scripts/winbuild.bat  запуск cargo с окружением MSVC на этой машине
tools/gen_icons.py    генерация иконок приложения
```

## Сборка

Нужны Rust (MSVC), Visual Studio Build Tools (C++), Windows SDK. Для сборки из Git Bash на этой машине:

```bash
cmd.exe //c "scripts\\winbuild.bat build --workspace"
```

Бинарники: `target/debug/rustram.exe`, `target/debug/rustram-helper.exe`, `target/debug/rustram-app.exe`.
На другой машине запускайте `cargo` из окружения MSVC (`vcvars64.bat`) или Developer Command Prompt.

## Как запустить

**Настольное приложение (Tauri 2).** Это обычное отдельное окно Windows, а не браузер: Tauri использует встроенный в Windows компонент WebView2. `app/ui/index.html` — только разметка внутри этого окна, веб-сервер не поднимается, адрес в браузере не открывается.

1. Собрать release-версию:

```bash
cmd.exe //c "scripts\\winbuild.bat build --release -p rustram-app -p rustram-cli -p rustram-helper"
```

2. Запустить `target\release\rustram-app.exe` (двойной щелчок или из консоли). Консольного окна у release-версии нет.

Для разработки без сборки release:

```bash
cmd.exe //c "scripts\\winbuild.bat run -p rustram-app"
```

Важно для переноса на другой компьютер: рядом с `rustram-app.exe` (и `rustram.exe`) должен лежать `rustram-helper.exe` (он нужен для действий с правами администратора), а папка `rules/` должна быть в корневом каталоге репозитория или рядом с exe (поиск идёт в `./rules`, `<папка exe>/rules`, на два уровня выше и в корне workspace). Helper обменивается данными с приложением через защищённый именованный pipe с ACL текущего пользователя и не читает запросы из временных файлов.

**CLI.** `target\release\rustram.exe ps`, `rustram.exe disk scan C:\Users`, `rustram.exe --help`. Все команды описаны ниже.

## Публикация на GitHub и обновления

```bash
git init
git add .
git commit -m "RustRam: обзор памяти, процессов и SSD для Windows"
git branch -M main
git remote add origin https://github.com/Narek-D8v/RustRam.git
git push -u origin main
```

**Автоматический релиз:** после пуша тега `v0.2.0` workflow `.github/workflows/release.yml` соберёт бинарники, создаст `RustRam-<версия>-windows-x86_64.zip` (внутри `rustram-app.exe`, `rustram-helper.exe`, `rustram.exe`, `rules/`, `README.md`), посчитает SHA-256 и приложит архив вместе с `.sha256` к релизу.

**Локальная сборка архива:**

```bash
cmd.exe //c "scripts\\package-release.bat 0.2.0"
```

**Обновление из приложения:** Настройки → «Обновление» → «Проверить обновления». Приложение запрашивает последний релиз GitHub, сравнивает версии, скачивает ZIP и проверяет SHA-256 (поле `digest` GitHub или sidecar-файл `.sha256`). После нажатия «Скачать и установить» приложение закрывается, фоновый скрипт копирует распакованные файлы поверх установки и перезапускает программу. Папка установки должна быть доступна для записи; лог копирования пишется в `%LOCALAPPDATA%\RustRam\update.log`.

То же из CLI: `rustram update check` и `rustram update install`.

## CLI: основные команды

```bash
rustram ps                      # процессы, группы по приложениям, разбивка памяти
rustram ps --all --tasks        # все процессы, с задачами планировщика
rustram memory                  # RAM, кэш, пулы ядра, commit, файл подкачки
rustram disk scan <путь>        # что занимает место + категории очистки
rustram disk snapshot <путь>    # сохранить снимок размеров
rustram disk diff [<путь>]      # что выросло с прошлого снимка
rustram disk duplicates <путь>  # дубликаты: предпросмотр
rustram disk duplicates <путь> --delete --apply   # лишние копии в корзину
rustram disk clean --level safe                   # сухой прогон
rustram disk clean --level safe --apply           # в корзину (только корзина!)
rustram disk large <путь> --min-mb 100            # большие файлы (только список)
rustram analyze <PID|имя>       # правила; при риске >= 60 — VT, веб, ИИ
rustram analyze <PID> --ai --show-payload         # показать, что уйдёт провайдеру
rustram leaks --interval 60     # поиск утечек: замеры private bytes
rustram update check            # проверить релиз на GitHub
rustram update install          # скачать с SHA-256 и установить при выходе
rustram intel hash <файл|sha256>
rustram intel search "<запрос>"
rustram actions log
rustram actions undo <id>
rustram actions kill <pid> [--apply]
rustram actions suspend|resume|empty-workset|eco <pid> [--apply]
rustram actions stop-service|start-service|disable-service|enable-service <имя> [--apply]
rustram actions disable-autostart <имя> [--apply]
rustram actions run-tool dism_component_cleanup|cleanmgr_c|docker_system_prune|powercfg_h_off [--apply]
rustram config show|init|path
rustram secrets set <провайдер>   # ключ вводится из stdin (или --key)
rustram secrets list
```

Все действия без `--apply` — только сухой прогон. Критичные процессы (`system`, `csrss`, `lsass`, `winlogon`, `svchost` и др.) защищены в коде и не могут быть остановлены ни правилами, ни ИИ. Файлы удаляются только в корзину; ссылки и junction не обходятся и не удаляются; запрещённые пути (`System32`, `pagefile.sys`, реестр и др.) зашиты в коде.

## ИИ и ключи

Модели и адреса лежат в `%APPDATA%\RustRam\config.toml` (`rustram config init` создаст шаблон с провайдерами local/Ollama, LM Studio, Groq, OpenRouter, Gemini, NVIDIA, OpenAI, Claude). Ключи — в Windows Credential Manager (`rustram secrets set <имя>`) или в переменных окружения (`GROQ_API_KEY`, `OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `VIRUSTOTAL_API_KEY`, `BRAVE_API_KEY`, `TAVILY_API_KEY`, …).

В режиме «только локально» (`[general] local_only = true` или `--local-only`) облако и веб-поиск выключены. Перед отправкой из путей убирается имя пользователя, из командных строк вырезаются токены и пароли; факты и веб-фрагменты передаются модели как недоверенные данные в теге `<untrusted_data>`. Неверный формат ответа модели даёт вердикт «неизвестно».

## Безопасность действий

Действия с правами администратора выполняет отдельный бинарник `rustram-helper.exe` (запуск с UAC через PowerShell `Start-Process -Verb RunAs`). Он принимает только фиксированный набор команд (`crates/helper/src/protocol.rs`), проверяет PID по времени запуска и пути, отказывает критичным процессам и запускает только инструменты из белого списка. Журнал действий хранится в SQLite (`%LOCALAPPDATA%\RustRam\rustram.db`); откат поддерживается для служб, автозагрузки и приостановки процессов.

Переменные для отладки: `RUSTRAM_DB` — путь к базе, `RUSTRAM_CONFIG` — путь к конфигу, `RUSTRAM_RULES_DIR` — папка правил.

## Приложение Tauri

`app/src-tauri` использует те же крейты. Вкладки: Память, Процессы (с разбором и остановкой), Диск (сканирование, снимок, сравнение, план и очистка в корзину), Журнал (откат), Настройки. Запуск: `target/debug/rustram-app.exe`.
