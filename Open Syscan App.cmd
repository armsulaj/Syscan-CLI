@echo off
setlocal
set "SYSCAN_APP=%~dp0app\dist\Syscan - SIAT, SIEM and AI Pentesting Tool-win32-x64\Syscan - SIAT, SIEM and AI Pentesting Tool.exe"
if not exist "%SYSCAN_APP%" (
  echo Syscan desktop app was not found at:
  echo %SYSCAN_APP%
  echo.
  echo Open the app folder and run: npm run dist
  pause
  exit /b 1
)
start "" "%SYSCAN_APP%"
