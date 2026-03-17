@echo off
:: ShieldBoot Python GUI Launcher
title ShieldBoot Python

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Python is not installed or not in PATH.
    echo Download Python from: https://www.python.org/downloads/
    echo Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)

:: Install requirements silently
echo Installing dependencies...
pip install -r "%~dp0requirements.txt" --quiet 2>nul

:: Launch GUI
python "%~dp0shieldboot_gui.py"
pause
