@echo off
chcp 65001 >nul
title Zyvora Play Canli Sunucu - YouTube Sinema
cd /d "%~dp0"
echo ========================================================
echo   Zyvora Play Baslatiliyor... (npm install GEREKMEZ!)
echo ========================================================
echo.

where node >nul 2>nul
if %errorlevel% neq 0 (
  echo [HATA] Bilgisayarinda Node.js yuklu degil!
  start "" "https://nodejs.org/"
  pause
  exit /b 1
)

REM Eski acik kalmis sunucu varsa port 3000'i temizle
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":3000 " ^| findstr "LISTENING"') do (
  taskkill /PID %%a /F >nul 2>nul
)

echo Tarayici aciliyor: http://localhost:3000
echo (Bu siyah pencereyi uygulama acik oldugu surece kapatma!)
echo.
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://localhost:3000"
node server.js
pause
