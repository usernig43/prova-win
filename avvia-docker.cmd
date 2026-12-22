@echo off
rem Avvio con Docker Desktop.
cd /d "%~dp0"
docker info >nul 2>nul
if errorlevel 1 (
  echo Docker non risponde. Avvia Docker Desktop e riprova.
  pause
  exit /b 1
)
if not exist .env copy .env.example .env >nul
docker compose up -d --build
if errorlevel 1 (
  echo Avvio non riuscito: leggi il messaggio qui sopra.
) else (
  echo Apri http://localhost:8080 oppure la porta scelta in .env.
)
pause
