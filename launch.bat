@echo off
setlocal
cd /d "%~dp0"
echo ================================================
echo  BugHunter AI -- Maximum Power Edition
echo  For authorized security research only.
echo ================================================
echo.
echo Starting BugHunter AI...
if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" "%~dp0main.py"
) else (
    where py >nul 2>nul
    if not errorlevel 1 (
        py -3 "%~dp0main.py"
    ) else (
        python "%~dp0main.py"
    )
)
pause
