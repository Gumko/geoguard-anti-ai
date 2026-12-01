@echo off
cd /d "%~dp0"

echo Starting GeoGuard Win11 (User mode)...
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
echo For system services and HKLM policies, run GeoGuard-Admin.bat instead.
pause >nul
