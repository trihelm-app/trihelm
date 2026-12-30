@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\setup.ps1
exit /b %errorlevel%
