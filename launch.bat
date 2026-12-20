@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
echo ============================================================
echo  BugHunter AI v2.0 -- Defensive Security Auditing Workstation
echo  For private internal use and authorized security audits only.
echo ============================================================
echo.
echo Starting BugHunter AI v2.0...

set "EXIT_CODE=1"

if exist "%~dp0venv\Scripts\python.exe" (
    "%~dp0venv\Scripts\python.exe" "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

if exist "%~dp0.venv\Scripts\python.exe" (
    "%~dp0.venv\Scripts\python.exe" "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

py -3.12 --version >nul 2>nul
if not errorlevel 1 (
    py -3.12 "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

if exist "C:\Program Files\Python311\python.exe" (
    "C:\Program Files\Python311\python.exe" "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

py -3.11 --version >nul 2>nul
if not errorlevel 1 (
    py -3.11 "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

if exist "C:\Program Files\Python39\python.exe" (
    "C:\Program Files\Python39\python.exe" "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

py -3.9 --version >nul 2>nul
if not errorlevel 1 (
    py -3.9 "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

where python >nul 2>nul
if not errorlevel 1 (
    python "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

where py >nul 2>nul
if not errorlevel 1 (
    py -3 "%~dp0main.py"
    set "EXIT_CODE=!errorlevel!"
    goto :check_exit
)

echo.
echo [ERROR] Python 3.9, 3.11, or 3.12 was not found on this system.
echo Install Python 3.12 (recommended) or 3.11 and run: pip install -r requirements.txt
pause
exit /b 1

:check_exit
if not "!EXIT_CODE!"=="0" (
    echo.
    echo [ERROR] BugHunter AI exited with code !EXIT_CODE!.
    pause
)
exit /b !EXIT_CODE!
