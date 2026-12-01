@echo off
setlocal EnableExtensions
cd /d "%~dp0" || exit /b 1

where py >nul 2>nul
if errorlevel 1 (
  echo ERROR: Install the Windows Python launcher and Python 3.13 first.
  echo Prowler currently requires Python 3.10 through 3.13.
  pause
  exit /b 1
)
py -3.13 --version >nul 2>nul
if errorlevel 1 (
  echo ERROR: Python 3.13 was not found. Install Python 3.13, then retry.
  echo The dashboard's Python environment can remain separate.
  pause
  exit /b 1
)

if not exist ".prowler-clone\pyproject.toml" (
  where git >nul 2>nul
  if errorlevel 1 (
    echo ERROR: Git is required to clone the official Prowler repository.
    pause
    exit /b 1
  )
  git clone --depth 1 https://github.com/prowler-cloud/prowler.git .prowler-clone
  if errorlevel 1 exit /b 1
)

if not exist ".prowler-venv\Scripts\python.exe" py -3.13 -m venv .prowler-venv
if errorlevel 1 exit /b 1
".prowler-venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1
".prowler-venv\Scripts\python.exe" -m pip install -e .prowler-clone
if errorlevel 1 exit /b 1

echo.
echo Prowler is installed. Start the dashboard with host.bat; it will use:
echo %CD%\.prowler-venv\Scripts\prowler.exe
echo Then open Prowler Checks and connect a provider with read-only permissions.
pause
endlocal
