@echo off
setlocal disabledelayedexpansion

:: ============================================================================
:: SubZero CLI - Windows Portable Launcher
:: High-Speed OSINT & DNS Reconnaissance Engine
:: Open Source Community Edition
:: Version: 2.2.0
:: ============================================================================

title SubZero - OSINT & DNS Reconnaissance Platform

:: ----------------------------------------------------------------------------
:: 1. ENVIRONMENT CONFIGURATION & PATHS
:: ----------------------------------------------------------------------------
set "ROOT_DIR=%~dp0"
set "BIN_DIR=%ROOT_DIR%bin"
set "VENV_DIR=%ROOT_DIR%.venv"
set "VENV_ACTIVATE=%VENV_DIR%\Scripts\activate.bat"
set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"
set "CLI_SCRIPT=%ROOT_DIR%cli.py"
set "REQ_FILE=%ROOT_DIR%requirements.txt"

:: Ensure working directory is project root
cd /d "%ROOT_DIR%"

:: Create bin directory if absent
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"

:: Check execution mode (Interactive UI if no args, Direct CLI if args passed)
set "IS_INTERACTIVE=0"
if "%~1"=="" set "IS_INTERACTIVE=1"


:: ----------------------------------------------------------------------------
:: 2. RUNTIME RESOLUTION PIPELINE (FASTEST TO PORTABLE FALLBACK)
:: ----------------------------------------------------------------------------

:: [Priority 1] System-installed 'uv' (Instant startup)
where uv >nul 2>&1
if %ERRORLEVEL% equ 0 (
    "uv" run --with "requests>=2.31,<3" --with "dnspython>=2.6,<3" python "%CLI_SCRIPT%" %*
    goto :FINISH
)

:: [Priority 2] Portable 'uv' in bin\uv.exe
if exist "%BIN_DIR%\uv.exe" (
    "%BIN_DIR%\uv.exe" run --with "requests>=2.31,<3" --with "dnspython>=2.6,<3" python "%CLI_SCRIPT%" %*
    goto :FINISH
)

:: [Priority 3] Pre-configured local virtual environment (.venv)
if exist "%VENV_PYTHON%" (
    "%VENV_PYTHON%" "%CLI_SCRIPT%" %*
    goto :FINISH
)

:: [Priority 4] Python Launcher ('py')
where py >nul 2>&1
if %ERRORLEVEL% equ 0 (
    if not exist "%VENV_ACTIVATE%" (
        echo [*] First-time setup detected on this computer.
        echo [*] Creating isolated virtual environment (.venv^)...
        py -m venv "%VENV_DIR%"
        if errorlevel 1 goto :ERROR_HANDLER
    )
    call "%VENV_ACTIVATE%"
    if exist "%REQ_FILE%" pip install -q -r "%REQ_FILE%"
    python "%CLI_SCRIPT%" %*
    goto :FINISH
)

:: [Priority 5] Standard Python in system PATH ('python')
where python >nul 2>&1
if %ERRORLEVEL% equ 0 (
    if not exist "%VENV_ACTIVATE%" (
        echo [*] First-time setup detected on this computer.
        echo [*] Creating isolated virtual environment (.venv^)...
        python -m venv "%VENV_DIR%"
        if errorlevel 1 goto :ERROR_HANDLER
    )
    call "%VENV_ACTIVATE%"
    if exist "%REQ_FILE%" pip install -q -r "%REQ_FILE%"
    python "%CLI_SCRIPT%" %*
    goto :FINISH
)

:: [Priority 6] Zero-Dependency Bootstrap (Fresh PC with NO Python)
echo ============================================================================
echo   SubZero Portable Engine Auto-Bootstrap
echo ============================================================================
echo [*] No Python or UV installation detected on this computer.
echo [*] Automatic unverified binary download is disabled for security.
echo [*] Please install Python 3.10+ from https://www.python.org/downloads/
echo [*] or install uv from https://docs.astral.sh/uv/getting-started/installation/
echo.

:ERROR_HANDLER
echo.
echo [!] ERROR: Could not launch SubZero reconnaissance engine.
echo [!] Please ensure Python or uv is installed.
echo.
if "%IS_INTERACTIVE%"=="1" pause
exit /b 1

:FINISH
set "EXIT_CODE=%ERRORLEVEL%"
if "%IS_INTERACTIVE%"=="1" (
    echo.
    echo Reconnaissance finished. Press any key to exit...
    pause >nul
)
exit /b %EXIT_CODE%
