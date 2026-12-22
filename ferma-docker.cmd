@echo off
rem Ferma i container. I dati restano.
cd /d "%~dp0"
docker compose down
pause
