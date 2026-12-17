param([string]$Version = "")

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if (-not $Version) {
    $conf = Get-Content -LiteralPath (Join-Path $root 'app/src-tauri/tauri.conf.json') -Raw | ConvertFrom-Json
    $Version = $conf.version
}

$name = "RustRam-$Version-windows-x86_64"
$dist = Join-Path $root 'dist'
$dir = Join-Path $dist $name

Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $dir 'rules') -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $root 'target/release/rustram-app.exe') -Destination $dir -Force
Copy-Item -LiteralPath (Join-Path $root 'target/release/rustram-helper.exe') -Destination $dir -Force
Copy-Item -LiteralPath (Join-Path $root 'target/release/rustram.exe') -Destination $dir -Force
Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $dir -Force
Copy-Item -Path (Join-Path $root 'rules/*') -Destination (Join-Path $dir 'rules') -Recurse -Force

$zip = Join-Path $dist "$name.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $dir -DestinationPath $zip -CompressionLevel Optimal

$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$zip.sha256" -Value "$hash  $name.zip" -NoNewline -Encoding ascii

Write-Host "Готово: $zip"
Write-Host "SHA-256: $hash"
