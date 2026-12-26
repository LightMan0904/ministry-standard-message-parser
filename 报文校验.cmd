@echo off
rem ============================================================
rem  Offline frame validator - command-line launcher (ASCII only)
rem  Paste hexadecimal/log text, or drag a .txt capture onto this file.
rem  Set MSGCHECK_NO_PAUSE=1 for non-interactive use.
rem ============================================================
chcp 65001 >nul 2>nul
setlocal
cd /d "%~dp0"

set "PYEXE="
py -3 -c "import sys" >nul 2>nul
if not errorlevel 1 set "PYEXE=py -3"
if not defined PYEXE python -c "import sys" >nul 2>nul
if not defined PYEXE if not errorlevel 1 set "PYEXE=python"
if not defined PYEXE goto nopython

set "PYTHONIOENCODING=utf-8"
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
%PYEXE% -B "%~dp0frame_check.py" %*
set "RC=%ERRORLEVEL%"
echo.
if /I not "%MSGCHECK_NO_PAUSE%"=="1" pause
exit /b %RC%

:nopython
echo.
echo [ERROR] Python 3.8 or newer was not found on PATH.
echo         Install Python 3, or run: py -3 "%~dp0frame_check.py"
echo.
if /I not "%MSGCHECK_NO_PAUSE%"=="1" pause
exit /b 2

