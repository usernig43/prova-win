@echo off
rem Avvio senza Docker. Serve solo uv, che scarica Python e le librerie.
setlocal
cd /d "%~dp0"
set "PATH=%PATH%;%LOCALAPPDATA%\Microsoft\WinGet\Links;%USERPROFILE%\.local\bin"
where uv >nul 2>nul
if not errorlevel 1 goto pronto

echo Manca uv, il programma gratuito che scarica Python e le librerie.
set "RISPOSTA="
set /p "RISPOSTA=Lo installo adesso con winget? [S/N] "
if /i not "%RISPOSTA%"=="S" goto manca
winget install --id=astral-sh.uv -e --accept-source-agreements --accept-package-agreements
where uv >nul 2>nul
if not errorlevel 1 goto pronto

:manca
echo Installa uv con:  winget install --id=astral-sh.uv -e
echo Poi chiudi questa finestra e riavvia avvia.cmd.
pause
exit /b 1

:pronto
if not exist .env copy .env.example .env >nul
rem Il proxy scritto in .env serve anche a uv per scaricare Python e le librerie.
for /f "usebackq tokens=1,* delims==" %%a in (".env") do if /i "%%a"=="HTTPS_PROXY" if not "%%b"=="" set "HTTPS_PROXY=%%b"
rem Usa anche i certificati installati in Windows dall'azienda.
set "UV_SYSTEM_CERTS=1"
set "PYTHONUTF8=1"
echo Il primo avvio scarica Python, le librerie e circa 1,1 GB di dati.
echo Quando compare "Interfaccia:", apri quell'indirizzo nel browser.
echo Per fermare: Ctrl+C. I dati restano nella cartella data.
uv run --frozen --no-dev --env-file .env python -m vulnprio.cli
if errorlevel 1 echo Il sistema si e' fermato. Se non lo hai fermato tu, leggi il messaggio qui sopra.
pause
