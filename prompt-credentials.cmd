@echo off
title Family Pi Guard - local credential prompt (password stays on this PC)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0prompt-credentials.ps1"
echo.
pause
