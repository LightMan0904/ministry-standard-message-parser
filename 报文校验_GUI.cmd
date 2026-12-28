@echo off
rem ============================================================
rem  Offline frame validator - GUI launcher (ASCII only)
rem  Starts the PySide6 workbench without console when pythonw exists.
rem  You can drag a .txt capture onto this file to open it.
rem ============================================================
chcp 65001 >nul 2>nul
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONUTF8=1"

set "PYW="
where pythonw >nul 2>nul
if not errorlevel 1 set "PYW=pythonw"
if defined PYW goto startgui

where python >nul 2>nul
if not errorlevel 1 goto fallback
echo [ERROR] Python 3.8 or newer was not found on PATH. 1>&2
if /I not "%MSGCHECK_NO_PAUSE%"=="1" pause
exit /b 2

:fallback
python -B "%~dp0frame_check_gui.pyw" %*
if errorlevel 1 if /I not "%MSGCHECK_NO_PAUSE%"=="1" pause
exit /b 0

:startgui
start "" "%PYW%" -B "%~dp0frame_check_gui.pyw" %*
exit /b 0

