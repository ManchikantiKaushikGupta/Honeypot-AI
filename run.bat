

@echo off
setlocal EnableDelayedExpansion
title Self-Evolving AI Honeypot

:: ============================================================
::  Self-Evolving AI Honeypot - Launcher
::  Usage: run.bat [option]
::    run.bat           -> interactive menu
::    run.bat all       -> backend + Next.js frontend + ssh
::    run.bat backend   -> FastAPI only (port 8000)
::    run.bat frontend  -> Next.js SOC Dashboard only (port 3000)
::    run.bat streamlit -> Legacy Streamlit UI only (port 8501)
::    run.bat ssh       -> SSH honeypot only (port 2222)
::    run.bat cli       -> Interactive Terminal CLI
::    run.bat test      -> run pytest
::    run.bat docker    -> docker compose up --build
:: ============================================================

cd /d "%~dp0"

:: ── Colours (works in Windows Terminal / modern cmd) ─────────
for /f %%A in ('echo prompt $E ^| cmd') do set "ESC=%%A"
set "CYAN=%ESC%[96m"
set "GREEN=%ESC%[92m"
set "YELLOW=%ESC%[93m"
set "RED=%ESC%[91m"
set "BOLD=%ESC%[1m"
set "RESET=%ESC%[0m"

:: ── Banner ────────────────────────────────────────────────────
echo.
echo %CYAN%%BOLD%  ==========================================%RESET%
echo %CYAN%%BOLD%    Self-Evolving AI Honeypot  v0.2.0%RESET%
echo %CYAN%%BOLD%  ==========================================%RESET%
echo.

:: ── Handle command-line argument ─────────────────────────────
if /i "%~1"=="all"       goto :run_all
if /i "%~1"=="backend"   goto :run_backend_only
if /i "%~1"=="frontend"  goto :run_frontend_only
if /i "%~1"=="streamlit" goto :run_streamlit_only
if /i "%~1"=="ssh"       goto :run_ssh_only
if /i "%~1"=="cli"       goto :run_cli_only
if /i "%~1"=="test"      goto :run_tests
if /i "%~1"=="docker"    goto :run_docker
if not "%~1"==""         goto :bad_arg

:: ── Interactive menu ─────────────────────────────────────────
:menu
echo  %BOLD%Select an option:%RESET%
echo.
echo   %GREEN%[1]%RESET%  Start All  (Backend + Next.js SOC Dashboard + SSH honeypot)
echo   %GREEN%[2]%RESET%  Start Backend only  (FastAPI - port 8000)
echo   %GREEN%[3]%RESET%  Start Frontend only (Next.js SOC Dashboard - port 3000)
echo   %GREEN%[4]%RESET%  Start SSH Honeypot only (port 2222)
echo   %GREEN%[5]%RESET%  Start Interactive Terminal CLI (no browser)
echo   %GREEN%[6]%RESET%  Run Tests  (pytest -v)
echo   %GREEN%[7]%RESET%  Docker Compose (build + up)
echo   %GREEN%[8]%RESET%  Start Legacy Streamlit UI (port 8501)
echo   %GREEN%[Q]%RESET%  Quit
echo.
set /p "CHOICE=  Enter choice: "

if /i "%CHOICE%"=="1" goto :run_all
if /i "%CHOICE%"=="2" goto :run_backend_only
if /i "%CHOICE%"=="3" goto :run_frontend_only
if /i "%CHOICE%"=="4" goto :run_ssh_only
if /i "%CHOICE%"=="5" goto :run_cli_only
if /i "%CHOICE%"=="6" goto :run_tests
if /i "%CHOICE%"=="7" goto :run_docker
if /i "%CHOICE%"=="8" goto :run_streamlit_only
if /i "%CHOICE%"=="q" goto :quit
if /i "%CHOICE%"=="Q" goto :quit

echo  %RED%Invalid choice. Try again.%RESET%
echo.
goto :menu

:: ────────────────────────────────────────────────────────────
:run_all
echo.
echo %YELLOW%  Starting Backend, Next.js SOC Dashboard, and SSH Honeypot...%RESET%
echo  %BOLD%Press Ctrl+C in any window to stop that service.%RESET%
echo.
call :check_env
call :check_frontend_env
call :start_backend
timeout /t 3 /nobreak >nul
call :start_frontend
call :start_ssh
echo.
echo %GREEN%  All services launched.%RESET%
echo   Backend  : http://127.0.0.1:8000
echo   API Docs : http://127.0.0.1:8000/docs
echo   Dashboard: http://localhost:3000
echo   SSH      : ssh admin@localhost -p 2222
echo.
pause
goto :eof

:: ────────────────────────────────────────────────────────────
:run_backend_only
echo.
echo %YELLOW%  Starting FastAPI Backend on port 8000...%RESET%
call :check_env
call :start_backend_wait
goto :eof

:: ────────────────────────────────────────────────────────────
:run_frontend_only
echo.
echo %YELLOW%  Starting Next.js SOC Dashboard on port 3000...%RESET%
echo  %BOLD%Make sure the backend is already running on port 8000!%RESET%
echo.
call :check_frontend_env
call :start_frontend_wait
goto :eof

:: ────────────────────────────────────────────────────────────
:run_streamlit_only
echo.
echo %YELLOW%  Starting Legacy Streamlit Dashboard on port 8501...%RESET%
echo  %BOLD%Make sure the backend is already running!%RESET%
echo.
python -m streamlit run frontend/app.py
goto :eof

:: ────────────────────────────────────────────────────────────
:run_ssh_only
echo.
echo %YELLOW%  Starting SSH Honeypot on port 2222...%RESET%
echo  %BOLD%Make sure the backend is already running!%RESET%
echo.
call :start_ssh_wait
goto :eof

:: ────────────────────────────────────────────────────────────
:run_cli_only
echo.
echo %YELLOW%  Starting Interactive Terminal CLI...%RESET%
call :check_env
python cli.py
goto :eof

:: ────────────────────────────────────────────────────────────
:run_tests
echo.
echo %YELLOW%  Running pytest...%RESET%
echo.
python -m pytest -v
echo.
if %ERRORLEVEL%==0 (
    echo %GREEN%  All tests passed!%RESET%
) else (
    echo %RED%  Some tests failed. See output above.%RESET%
)
echo.
pause
goto :eof

:: ────────────────────────────────────────────────────────────
:run_docker
echo.
echo %YELLOW%  Building and starting Docker containers...%RESET%
echo.
where docker >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo %RED%  ERROR: Docker not found. Install Docker Desktop first.%RESET%
    echo  https://www.docker.com/products/docker-desktop
    echo.
    pause
    goto :eof
)
docker compose up --build -d
if %ERRORLEVEL%==0 (
    echo.
    echo %GREEN%  Containers started.%RESET%
    echo   Backend  : http://localhost:8000
    echo   Dashboard: http://localhost:8501
    echo.
    echo  To view logs : docker compose logs -f
    echo  To stop      : docker compose down
) else (
    echo %RED%  Docker Compose failed. Check output above.%RESET%
)
echo.
pause
goto :eof

:: ────────────────────────────────────────────────────────────
:: Helper: check .env exists
:check_env
if not exist ".env" (
    echo %YELLOW%  .env not found — copying from .env.example%RESET%
    copy /y ".env.example" ".env" >nul
    echo  Edit .env to configure LM Studio URL and other settings.
    echo.
)
goto :eof

:: ────────────────────────────────────────────────────────────
:: Helper: check frontend .env.local and node_modules exist
:check_frontend_env
if not exist "frontend\.env.local" (
    if exist "frontend\.env.example" (
        echo %YELLOW%  frontend\.env.local not found - copying from frontend\.env.example%RESET%
        copy /y "frontend\.env.example" "frontend\.env.local" >nul
    )
)
if not exist "frontend\node_modules" (
    echo %YELLOW%  frontend\node_modules not found - running npm install...%RESET%
    pushd frontend
    call npm install
    popd
)
goto :eof

:: ────────────────────────────────────────────────────────────
:: Helper: start backend in a new window (non-blocking)
:start_backend
echo  [Backend ] Launching FastAPI in new window...
start "Honeypot Backend (port 8000)" cmd /k "title Honeypot Backend && python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload"
goto :eof

:: Helper: start backend in THIS window (blocking)
:start_backend_wait
echo   http://127.0.0.1:8000/docs
echo.
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
goto :eof

:: ────────────────────────────────────────────────────────────
:: Helper: start Next.js frontend in a new window (non-blocking)
:start_frontend
echo  [Frontend] Launching Next.js SOC Dashboard in new window...
start "Honeypot SOC Dashboard (port 3000)" /D "%~dp0frontend" cmd /k "title Honeypot SOC Dashboard && npm run dev"
goto :eof

:: Helper: start Next.js frontend in THIS window (blocking)
:start_frontend_wait
cd /d "%~dp0frontend"
npm run dev
goto :eof

:: ────────────────────────────────────────────────────────────
:: Helper: start SSH in a new window (non-blocking)
:start_ssh
echo  [SSH     ] Launching SSH honeypot in new window...
start "Honeypot SSH (port 2222)" cmd /k "title Honeypot SSH Honeypot && python -m backend.ssh.launcher"
goto :eof

:: Helper: start SSH in THIS window (blocking)
:start_ssh_wait
python -m backend.ssh.launcher
goto :eof

:: ────────────────────────────────────────────────────────────
:bad_arg
echo.
echo %RED%  Unknown argument: %~1%RESET%
echo.
echo  Usage:
echo    run.bat              - interactive menu
echo    run.bat all          - backend + Next.js frontend + ssh
echo    run.bat backend      - FastAPI only
echo    run.bat frontend     - Next.js SOC Dashboard only
echo    run.bat streamlit    - Legacy Streamlit UI only
echo    run.bat ssh          - SSH honeypot only
echo    run.bat cli          - Interactive Terminal CLI
echo    run.bat test         - pytest
echo    run.bat docker       - docker compose up --build
echo.
pause
goto :eof

:quit
echo.
echo  Goodbye!
echo.
goto :eof

