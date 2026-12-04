@echo off
title Zero-Trust P2P Swarm Host
cls
echo ===================================================
echo   Starting Zero-Trust P2P Swarm Host on Windows
echo ===================================================
echo.
if exist "%~dp0venv\Scripts\python.exe" (
    "%~dp0venv\Scripts\python.exe" run_host.py
) else (
    python run_host.py
)
pause
