@echo off
REM AI-NIDS REST API Launcher for Windows
REM Standalone executable wrapper for the NIDS API
REM Runs completely locally without external dependencies

setlocal enabledelayedexpansion

REM Get the directory where this script is located
set SCRIPT_DIR=%~dp0
set REPO_ROOT=%SCRIPT_DIR%..
set VENV_DIR=%REPO_ROOT%\.venv
set PYTHON_BIN=%VENV_DIR%\Scripts\python.exe

REM Check if venv exists
if not exist "%PYTHON_BIN%" (
    echo Error: Python virtual environment not found at %VENV_DIR%
    echo Please run: make install
    pause
    exit /b 1
)

REM Display banner
cls
echo.
echo ======================================================
echo   AI-NIDS REST API - Local Standalone Server
echo   Running on: http://localhost:8000
echo   Swagger UI: http://localhost:8000/docs
echo   ReDoc: http://localhost:8000/redoc
echo ======================================================
echo.

REM Change to repository root and launch the API
cd /d "%REPO_ROOT%"
"%PYTHON_BIN%" scripts\nids_api_launcher.py %*
pause
