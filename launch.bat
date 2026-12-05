@echo off
echo ================================================
echo  BugHunter AI -- Maximum Power Edition
echo  For authorized security research only.
echo ================================================
echo.
echo Starting BugHunter AI...
if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" main.py
) else (
    where py >nul 2>nul && (py -3 main.py) || (python main.py)
)
pause
