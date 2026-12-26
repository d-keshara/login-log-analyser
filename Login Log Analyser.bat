@echo off
rem Double-click this file, or drop one or more log files on it.
setlocal
title Login Log Analyser
set "RESULT=2"

python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" during setup.
  goto end
)

if "%~1"=="" (
  python "%~dp0login_log.py"
) else (
  python "%~dp0login_log.py" --open %*
)
set "RESULT=%ERRORLEVEL%"

:end
echo.
pause
exit /b %RESULT%
