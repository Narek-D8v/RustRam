@echo off
setlocal
call "%~dp0winbuild.bat" build --release -p rustram-app -p rustram-cli -p rustram-helper
if errorlevel 1 exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0package-release.ps1" %*
