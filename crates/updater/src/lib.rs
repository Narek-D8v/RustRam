//! GitHub Releases updater for the portable RustRam build.
//!
//! No Tauri updater signatures are used: releases are plain ZIP archives with
//! a SHA-256 checksum. The app checks the release, downloads and verifies the
//! archive, unpacks it into a staging directory and starts a small PowerShell
//! script that replaces the files after the app exits.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub const REPO: &str = "Narek-D8v/RustRam";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_URL: &str = "https://github.com/Narek-D8v/RustRam/releases";

const API_BASE: &str = "https://api.github.com";
const NOTES_LIMIT: usize = 3000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    pub size: u64,
    pub download_url: String,
    /// GitHub provides `digest: sha256:...` for uploaded assets.
    #[serde(default)]
    pub digest: Option<String>,
    /// Fallback `<asset>.sha256` sidecar shipped in the same release.
    #[serde(default)]
    pub checksum_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub name: String,
    pub published_at: String,
    pub notes: String,
    pub html_url: String,
    pub assets: Vec<UpdateAsset>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release: Option<ReleaseInfo>,
    pub releases_url: String,
    pub message: String,
}

fn client() -> Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "Accept",
        reqwest::header::HeaderValue::from_static("application/vnd.github+json"),
    );
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("RustRam/{}", CURRENT_VERSION))
        .default_headers(headers)
        .build()
        .context("не удалось создать HTTP-клиент")
}

fn api_error(code: u16, body: &str) -> anyhow::Error {
    let msg = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_string))
        .unwrap_or_else(|| body.chars().take(300).collect());
    if code == 403 {
        anyhow::anyhow!("GitHub API ограничил число запросов (403): {}", msg)
    } else {
        anyhow::anyhow!("GitHub API вернул {}: {}", code, msg)
    }
}

fn str_field(v: &serde_json::Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").to_string()
}

fn normalize_version(tag: &str) -> String {
    tag.trim().trim_start_matches(|c: char| c == 'v' || c == 'V').to_string()
}

/// Numeric prefix of a version, e.g. `v0.2.1-beta` -> `(0, 2, 1)`.
fn version_tuple(s: &str) -> (u64, u64, u64) {
    let s = normalize_version(s);
    let mut parts = s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u64>().unwrap_or(0));
    let a = parts.next().unwrap_or(0);
    let b = parts.next().unwrap_or(0);
    let c = parts.next().unwrap_or(0);
    (a, b, c)
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    version_tuple(latest) > version_tuple(current)
}

fn parse_asset(v: &serde_json::Value) -> UpdateAsset {
    UpdateAsset {
        name: str_field(v, "name"),
        size: v["size"].as_u64().unwrap_or(0),
        download_url: str_field(v, "browser_download_url"),
        digest: v["digest"].as_str().map(str::to_string),
        checksum_url: None,
    }
}

fn parse_release(v: &serde_json::Value) -> Result<ReleaseInfo> {
    let tag = str_field(v, "tag_name");
    if tag.is_empty() {
        bail!("у релиза GitHub нет tag_name");
    }
    let mut assets: Vec<UpdateAsset> = v["assets"]
        .as_array()
        .map(|a| a.iter().map(parse_asset).collect())
        .unwrap_or_default();
    // Link `.sha256` sidecars to their archives.
    let sidecars: std::collections::HashMap<String, String> = assets
        .iter()
        .filter(|a| a.name.ends_with(".sha256"))
        .map(|a| (a.name.trim_end_matches(".sha256").to_string(), a.download_url.clone()))
        .collect();
    for asset in assets.iter_mut() {
        if asset.digest.is_none() {
            asset.checksum_url = sidecars.get(&asset.name).cloned();
        }
    }
    Ok(ReleaseInfo {
        version: normalize_version(&tag),
        tag,
        name: str_field(v, "name"),
        published_at: str_field(v, "published_at"),
        notes: str_field(v, "body").chars().take(NOTES_LIMIT).collect(),
        html_url: str_field(v, "html_url"),
        assets,
    })
}

/// Query the latest non-draft release and compare it with the running build.
/// A repository without releases is not an error: `release` will be `None`.
pub async fn check() -> Result<UpdateStatus> {
    let client = client()?;
    let url = format!("{API_BASE}/repos/{REPO}/releases/latest");
    let response = client
        .get(&url)
        .send()
        .await
        .context("не удалось обратиться к GitHub API")?;
    let code = response.status().as_u16();
    let body = response.text().await?;

    let value = if code == 200 {
        serde_json::from_str::<serde_json::Value>(&body)?
    } else if code == 404 {
        // `/latest` skips pre-releases; use the list as a fallback.
        let url = format!("{API_BASE}/repos/{REPO}/releases?per_page=10");
        let response = client.get(&url).send().await?;
        let code2 = response.status().as_u16();
        let body2 = response.text().await?;
        if code2 != 200 {
            return Err(api_error(code2, &body2));
        }
        let list: Vec<serde_json::Value> = serde_json::from_str(&body2)?;
        match list.into_iter().find(|v| !v["draft"].as_bool().unwrap_or(false)) {
            Some(v) => v,
            None => {
                return Ok(UpdateStatus {
                    current_version: CURRENT_VERSION.to_string(),
                    latest_version: CURRENT_VERSION.to_string(),
                    update_available: false,
                    release: None,
                    releases_url: RELEASES_URL.to_string(),
                    message: "В репозитории пока нет опубликованных релизов".to_string(),
                })
            }
        }
    } else {
        return Err(api_error(code, &body));
    };

    let release = parse_release(&value)?;
    let available = is_newer(&release.version, CURRENT_VERSION);
    let message = if available {
        format!("Доступна версия {}", release.version)
    } else {
        format!("У вас актуальная версия ({})", CURRENT_VERSION)
    };
    Ok(UpdateStatus {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: release.version.clone(),
        update_available: available,
        release: Some(release),
        releases_url: RELEASES_URL.to_string(),
        message,
    })
}

fn asset_score(asset: &UpdateAsset) -> i32 {
    let n = asset.name.to_lowercase();
    let mut score = 0;
    if n.contains("windows") || n.contains("win64") || n.contains("win-x64") {
        score += 8;
    }
    if n.contains("x86_64") || n.contains("x64") {
        score += 4;
    }
    if n.contains("portable") {
        score += 2;
    }
    if n.contains("arm") || n.contains("ia32") || n.contains("setup") || n.contains("msi") {
        score -= 8;
    }
    score
}

/// Choose the Windows x64 ZIP from a release. Without one, updating is refused.
pub fn pick_asset(release: &ReleaseInfo) -> Result<UpdateAsset> {
    let mut zips: Vec<&UpdateAsset> = release
        .assets
        .iter()
        .filter(|a| a.name.to_lowercase().ends_with(".zip"))
        .collect();
    if zips.is_empty() {
        bail!("в релизе {} нет Windows ZIP-архива", release.version);
    }
    zips.sort_by(|a, b| {
        asset_score(b)
            .cmp(&asset_score(a))
            .then_with(|| b.size.cmp(&a.size))
    });
    Ok(zips[0].clone())
}

fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if cleaned.is_empty() { "update.zip".to_string() } else { cleaned }
}

/// Can files in this directory be replaced by the current process?
pub fn is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".rustram-write-test-{}", std::process::id()));
    match fs::write(&probe, b"test") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn staging_dir(version: &str) -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("RustRam"));
    let dir = base.join("RustRam").join("updates").join(safe_name(version));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn valid_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

async fn expected_hash(client: &reqwest::Client, asset: &UpdateAsset) -> Result<String> {
    if let Some(digest) = &asset.digest {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest).trim();
        if valid_hex(hex) {
            return Ok(hex.to_lowercase());
        }
    }
    if let Some(url) = &asset.checksum_url {
        let text = client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        let token = text
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches("sha256:");
        if valid_hex(token) {
            return Ok(token.to_lowercase());
        }
    }
    bail!(
        "у актива '{}' нет корректной контрольной суммы SHA-256 — обновление отклонено",
        asset.name
    )
}

/// Download an asset and verify its SHA-256 before it touches the disk.
pub async fn download(asset: &UpdateAsset, dest: &Path) -> Result<PathBuf> {
    let client = client()?;
    let expected = expected_hash(&client, asset).await?;
    let response = client
        .get(&asset.download_url)
        .send()
        .await?
        .error_for_status()
        .context("не удалось скачать архив обновления")?;
    let bytes = response.bytes().await?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if !expected.eq_ignore_ascii_case(&actual) {
        bail!("SHA-256 архива не совпал: ожидался {}, получен {}", expected, actual);
    }
    fs::create_dir_all(dest)?;
    let path = dest.join(safe_name(&asset.name));
    let tmp = path.with_extension("part");
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

fn normalize_entry_name(name: &str) -> Result<PathBuf> {
    let normalized = name.replace('\\', "/");
    let mut out = PathBuf::new();
    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => bail!("небезопасный путь в архиве обновления: {}", name),
        }
    }
    Ok(out)
}

fn common_prefix(entries: &[(usize, PathBuf)]) -> Option<PathBuf> {
    let first = entries.first()?.1.components().next()?;
    let prefix = match first {
        Component::Normal(part) => part.to_os_string(),
        _ => return None,
    };
    for (_, path) in entries {
        let mut parts = path.components();
        match parts.next() {
            Some(Component::Normal(part)) if part == prefix => {}
            _ => return None,
        }
        if parts.next().is_none() {
            return None;
        }
    }
    Some(PathBuf::from(prefix))
}

/// Unpack the archive into `target`, rejecting path traversal and stripping a
/// single common top level folder if the release was zipped from a directory.
pub fn extract(archive: &Path, target: &Path) -> Result<PathBuf> {
    let file = File::open(archive)?;
    let mut zip = zip::ZipArchive::new(file).context("не удалось открыть архив обновления")?;
    let mut entries = Vec::new();
    for i in 0..zip.len() {
        let entry = zip.by_index(i)?;
        if !entry.is_dir() {
            entries.push((i, normalize_entry_name(entry.name())?));
        }
    }
    let strip = common_prefix(&entries);
    fs::create_dir_all(target)?;
    for (i, name) in entries {
        let relative = strip
            .as_ref()
            .and_then(|p| name.strip_prefix(p).ok())
            .unwrap_or(&name);
        if relative.as_os_str().is_empty() {
            continue;
        }
        let out = target.join(relative);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut source = zip.by_index(i)?;
        let mut destination = File::create(&out)?;
        std::io::copy(&mut source, &mut destination)?;
    }
    Ok(target.to_path_buf())
}

/// Start a detached script that waits for this process to exit, copies the
/// unpacked files over the running installation and relaunches the app.
#[cfg(windows)]
pub fn spawn_apply(
    extracted: &Path,
    app_dir: &Path,
    app_pid: u32,
    restart_exe: &Path,
) -> Result<()> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let staging = extracted.parent().unwrap_or(extracted);
    let script_path = staging.join("apply-update.ps1");
    let quote = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$targetPid = {pid}
$appDir = {app_dir}
$stage = {stage}
$staging = {staging}
$exe = {exe}
for ($i = 0; $i -lt 900; $i++) {{
    $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) {{ break }}
    Start-Sleep -Milliseconds 100
}}
$copied = 0
Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {{
    $rel = $_.FullName.Substring($stage.Length).TrimStart([char]92, [char]47)
    $dst = Join-Path -Path $appDir -ChildPath $rel
    $dstDir = Split-Path -Path $dst -Parent
    if (-not (Test-Path -LiteralPath $dstDir)) {{ New-Item -ItemType Directory -Path $dstDir -Force | Out-Null }}
    Copy-Item -LiteralPath $_.FullName -Destination $dst -Force
    $copied++
}}
$logDir = Join-Path $env:LOCALAPPDATA 'RustRam'
if (-not (Test-Path -LiteralPath $logDir)) {{ New-Item -ItemType Directory -Path $logDir -Force | Out-Null }}
Add-Content -LiteralPath (Join-Path $logDir 'update.log') -Value ("{{0}} обновлено файлов: {{1}}" -f (Get-Date -Format o), $copied)
if (Test-Path -LiteralPath $exe) {{ Start-Process -FilePath $exe -WorkingDirectory $appDir }}
Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
"#,
        pid = app_pid,
        app_dir = quote(app_dir),
        stage = quote(extracted),
        staging = quote(staging),
        exe = quote(restart_exe),
    );
    fs::write(&script_path, script)?;
    std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("не удалось запустить сценарий установки обновления")?;
    Ok(())
}

#[cfg(not(windows))]
pub fn spawn_apply(
    _extracted: &Path,
    _app_dir: &Path,
    _app_pid: u32,
    _restart_exe: &Path,
) -> Result<()> {
    bail!("автоматическая замена файлов поддерживается только в Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn versions_compare_by_numeric_prefix() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("0.1.1-beta", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("v0.1", "0.1.9"));
    }

    #[test]
    fn rejects_unsafe_archive_paths() {
        assert!(normalize_entry_name("../evil.exe").is_err());
        assert!(normalize_entry_name("/etc/passwd").is_err());
        assert!(normalize_entry_name("C:\\Windows\\evil.exe").is_err());
        assert_eq!(
            normalize_entry_name("RustRam\\rules\\main.toml").unwrap(),
            PathBuf::from("RustRam/rules/main.toml")
        );
    }

    fn serve_once(body: &'static [u8]) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });
        (format!("http://{}/asset.zip", addr), handle)
    }

    #[tokio::test]
    async fn download_verifies_sha256() {
        let body = b"test archive payload";
        let (url, server) = serve_once(body);
        let asset = UpdateAsset {
            name: "RustRam-test.zip".into(),
            size: body.len() as u64,
            download_url: url,
            digest: Some(format!("sha256:{:x}", Sha256::digest(body))),
            checksum_url: None,
        };
        let dir = std::env::temp_dir().join(format!("rustram-download-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = download(&asset, &dir).await.unwrap();
        assert_eq!(fs::read(path).unwrap(), body);
        server.join().unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn download_rejects_wrong_sha256() {
        let body = b"test archive payload";
        let (url, server) = serve_once(body);
        let asset = UpdateAsset {
            name: "RustRam-test.zip".into(),
            size: body.len() as u64,
            download_url: url,
            digest: Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into()),
            checksum_url: None,
        };
        let dir = std::env::temp_dir().join(format!("rustram-download-bad-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(download(&asset, &dir).await.is_err());
        // Nothing is written to disk when the checksum does not match.
        assert!(!dir.exists());
        server.join().unwrap();
    }

    #[test]
    fn extracts_archive_and_strips_top_folder() {
        let dir = std::env::temp_dir().join(format!("rustram-updater-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("test.zip");
        {
            let file = File::create(&archive).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zip.start_file("RustRam/rustram-app.exe", opts).unwrap();
            zip.write_all(b"exe").unwrap();
            zip.start_file("RustRam/rules/main.toml", opts).unwrap();
            zip.write_all(b"rules").unwrap();
            zip.finish().unwrap();
        }
        let target = dir.join("out");
        let out = extract(&archive, &target).unwrap();
        assert_eq!(out, target);
        assert_eq!(fs::read(target.join("rustram-app.exe")).unwrap(), b"exe");
        assert_eq!(fs::read(target.join("rules/main.toml")).unwrap(), b"rules");
        fs::remove_dir_all(&dir).unwrap();
    }
}
