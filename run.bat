

@echo off
setlocal EnableDelayedExpansion
title Self-Evolving AI Honeypot

:: ============================================================
::  Self-Evolving AI Honeypot - Launcher
::  Usage: run.bat [option]
::    run.bat          -> interactive menu
::    run.bat all      -> backend + frontend + ssh
::    run.bat backend  -> FastAPI only
::    run.bat frontend -> Streamlit only
::    run.bat ssh      -> SSH honeypot only
::    run.bat test     -> run pytest
::    run.bat docker   -> docker compose up --build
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
if /i "%~1"=="all"      goto :run_all
if /i "%~1"=="backend"  goto :run_backend_only
if /i "%~1"=="frontend" goto :run_frontend_only
if /i "%~1"=="ssh"      goto :run_ssh_only
if /i "%~1"=="cli"      goto :run_cli_only
if /i "%~1"=="test"     goto :run_tests
if /i "%~1"=="docker"   goto :run_docker
if not "%~1"==""        goto :bad_arg

:: ── Interactive menu ─────────────────────────────────────────
:menu
echo  %BOLD%Select an option:%RESET%
echo.
echo   %GREEN%[1]%RESET%  Start All  (Backend + Frontend + SSH honeypot)
echo   %GREEN%[2]%RESET%  Start Backend only  (FastAPI - port 8000)
echo   %GREEN%[3]%RESET%  Start Frontend only (Streamlit - port 8501)
echo   %GREEN%[4]%RESET%  Start SSH Honeypot only (port 2222)
echo   %GREEN%[5]%RESET%  Start Interactive Terminal CLI (no browser)
echo   %GREEN%[6]%RESET%  Run Tests  (pytest -v)
echo   %GREEN%[7]%RESET%  Docker Compose (build + up)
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
if /i "%CHOICE%"=="q" goto :quit
if /i "%CHOICE%"=="Q" goto :quit

echo  %RED%Invalid choice. Try again.%RESET%
echo.
goto :menu

:: ────────────────────────────────────────────────────────────
:run_all
echo.
echo %YELLOW%  Starting Backend, Frontend, and SSH Honeypot...%RESET%
echo  %BOLD%Press Ctrl+C in any window to stop that service.%RESET%
echo.
call :check_env
call :start_backend
timeout /t 3 /nobreak >nul
call :start_frontend
call :start_ssh
echo.
echo %GREEN%  All services launched.%RESET%
echo   Backend  : http://127.0.0.1:8000
echo   API Docs : http://127.0.0.1:8000/docs
echo   Dashboard: http://localhost:8501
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
echo %YELLOW%  Starting Streamlit Dashboard on port 8501...%RESET%
echo  %BOLD%Make sure the backend is already running!%RESET%
echo.
call :start_frontend_wait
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
:: Helper: start frontend in a new window (non-blocking)
:start_frontend
echo  [Frontend] Launching Streamlit in new window...
start "Honeypot Dashboard (port 8501)" cmd /k "title Honeypot Dashboard && python -m streamlit run frontend/app.py"
goto :eof

:: Helper: start frontend in THIS window (blocking)
:start_frontend_wait
python -m streamlit run frontend/app.py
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
echo    run.bat all          - backend + frontend + ssh
echo    run.bat backend      - FastAPI only
echo    run.bat frontend     - Streamlit only
echo    run.bat ssh          - SSH honeypot only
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

