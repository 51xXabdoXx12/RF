@echo off
title Sentinel IoT Risk Assessment
cd /d "%~dp0"

where py >nul 2>nul
if not errorlevel 1 (
    set "PYTHON=py -3"
) else (
    where python >nul 2>nul
    if errorlevel 1 (
        echo Python 3.10 or newer was not found.
        echo Install Python and enable the Python Launcher or Add Python to PATH.
        pause
        exit /b 1
    )
    set "PYTHON=python"
)

if not exist .venv (
    %PYTHON% -m venv .venv
    if errorlevel 1 (
        echo Virtual environment creation failed.
        pause
        exit /b 1
    )
)
call .venv\Scripts\activate
python -m pip install --upgrade pip
if errorlevel 1 (
    echo pip upgrade failed.
    pause
    exit /b 1
)
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed. Check your internet connection.
    pause
    exit /b 1
)
start "" http://127.0.0.1:5000
python app.py
pause
