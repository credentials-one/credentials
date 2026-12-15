@echo off
setlocal
REM Install the standalone Credentials.one CLI from Windows CMD (no Node.js required).
set "INSTALL_PS1=%~dp0install.ps1"
if exist "%INSTALL_PS1%" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%INSTALL_PS1%"
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.ps1 | iex"
)
exit /b %ERRORLEVEL%
