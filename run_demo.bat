@echo off
cd /d "%~dp0"
python -m aegis_kg demo
if exist kg_output\dashboard.html start "" kg_output\dashboard.html
pause
