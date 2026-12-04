@echo off
title Zero-Trust P2P Node
cls
echo ===================================================
echo   Starting Zero-Trust P2P Node on Windows
echo ===================================================
echo.
set /p PEER_NAME="Enter your node username (default: Peer): "
if "%PEER_NAME%"=="" set PEER_NAME=Peer

if exist "%~dp0venv\Scripts\python.exe" (
    "%~dp0venv\Scripts\python.exe" start_node.py -u "%PEER_NAME%" -d
) else (
    python start_node.py -u "%PEER_NAME%" -d
)
pause
