@echo off
title Zero-Trust P2P Local Multi-Tab Swarm
cls
echo ===================================================
echo   Starting Zero-Trust P2P Local Multi-Tab Swarm
echo ===================================================
echo.
if exist "%~dp0venv\Scripts\python.exe" (
    "%~dp0venv\Scripts\python.exe" run_local.py %*
) else (
    python run_local.py %*
)
pause
