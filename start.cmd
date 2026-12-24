@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  py -3.13 -m venv .venv
  if errorlevel 1 goto fail
)
set "PY=.venv\Scripts\python.exe"
"%PY%" -c "import fastapi, uvicorn, pandas, reportlab, requests" 2>nul
if errorlevel 1 (
  "%PY%" -m pip install -r requirements.txt
  if errorlevel 1 goto fail
)
if not exist frontend\node_modules\.bin\vite.cmd (
  call npm --prefix frontend ci
  if errorlevel 1 goto fail
)
call npm --prefix frontend run build
if errorlevel 1 goto fail
echo Open http://127.0.0.1:8765 in your browser. Press Ctrl+C to stop.
"%PY%" -m uvicorn threatlens.api:app --host 127.0.0.1 --port 8765 --no-access-log
exit /b %errorlevel%
:fail
echo Startup failed. Check Python 3.13, Node.js 24 and the installation instructions.
exit /b 1
