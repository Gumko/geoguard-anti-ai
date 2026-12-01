@echo off
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% NEQ 0 (
    echo Requesting Administrator privileges for GeoGuard Win11...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo Starting GeoGuard Win11 (Administrator mode)...
start "" /b node "%~dp0server.js"
timeout /t 2 /nobreak >nul

if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app=http://127.0.0.1:3847
) else if exist "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" --app=http://127.0.0.1:3847
) else (
    start "" http://127.0.0.1:3847
)

echo.
echo GeoGuard Win11 is running at http://127.0.0.1:3847
echo Keep this window open while using the app. Press Ctrl+C to stop.
pause >nul
