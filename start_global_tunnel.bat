@echo off
setlocal EnableExtensions
cd /d "%~dp0" || exit /b 1

echo ====================================================================
echo MultiCloudSecurity - Global Cloudflare Tunnel Launcher
echo ====================================================================
echo.

if exist ".venv\Scripts\python.exe" (
  set "MCS_PYTHON=%CD%\.venv\Scripts\python.exe"
) else (
  set "MCS_PYTHON=python"
)

:: Find cloudflared
where cloudflared >nul 2>nul
if errorlevel 1 (
  if exist "cloudflared.exe" (
    set "CLOUDFLARED_BIN=%CD%\cloudflared.exe"
  ) else if exist "%ProgramFiles%\Cloudflare\cloudflared\cloudflared.exe" (
    set "CLOUDFLARED_BIN=%ProgramFiles%\Cloudflare\cloudflared\cloudflared.exe"
  ) else if exist "%ProgramFiles(x86)%\Cloudflare\cloudflared\cloudflared.exe" (
    set "CLOUDFLARED_BIN=%ProgramFiles(x86)%\Cloudflare\cloudflared\cloudflared.exe"
  ) else (
    echo [!] cloudflared not found in PATH or standard directories.
    echo Downloading cloudflared standalone executable...
    powershell -NoProfile -Command "Invoke-WebRequest -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile 'cloudflared.exe'"
    if exist "cloudflared.exe" (
      set "CLOUDFLARED_BIN=%CD%\cloudflared.exe"
    ) else (
      echo [ERROR] Failed to obtain cloudflared.exe. Please install via: winget install Cloudflare.cloudflared
      pause
      exit /b 1
    )
  )
) else (
  set "CLOUDFLARED_BIN=cloudflared"
)

:: Check if server is already running on port 8000
set "PORT_IN_USE=0"
powershell -NoProfile -Command "try{$c=New-Object Net.Sockets.TcpClient;$c.Connect('127.0.0.1',8000);$c.Close();exit 0}catch{exit 1}"
if not errorlevel 1 set "PORT_IN_USE=1"

if "%PORT_IN_USE%"=="0" (
  echo Starting MultiCloudSecurity server on port 8000...
  start "MultiCloudSecurity Server" "%MCS_PYTHON%" -m dashboard.app
  echo Waiting for server to become ready...
  powershell -NoProfile -Command "$ready=$false; for($i=0;$i -lt 30;$i++){try{$client=New-Object Net.Sockets.TcpClient;$client.Connect('127.0.0.1',8000);$client.Close();$ready=$true;break}catch{Start-Sleep -Milliseconds 500}}; if($ready){exit 0}else{exit 1}"
) else (
  echo MultiCloudSecurity server is already active on port 8000.
)

echo.
echo Starting Cloudflare Tunnel to publish your server globally with HTTPS...
echo Look for the 'https://*.trycloudflare.com' URL below.
echo Share that link with teammates on any laptop!
echo (Keep this terminal open while hosting)
echo ====================================================================
echo.

"%CLOUDFLARED_BIN%" tunnel --url http://localhost:8000

pause
