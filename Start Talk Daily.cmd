@echo off
setlocal
cd /d "%~dp0"
start "Talk Daily Server" /min node server.mjs
timeout /t 2 /nobreak >nul
start "" http://127.0.0.1:8000
endlocal
