@echo off
REM Native: no Docker. Windows: double-click start-native.bat
cd /d %~dp0
IF NOT EXIST .venv python -m venv .venv
call .venv\Scripts\activate.bat
pip install --upgrade pip
pip install -r requirements.txt
set USE_SQLITE=true
set USE_IN_MEMORY_CHANNELS=true
set CELERY_TASK_ALWAYS_EAGER=true
set DEBUG=True
if "%SECRET_KEY%"=="" set SECRET_KEY=dev-only-change-me
python manage.py migrate --noinput
echo.
echo MEGIDO (native) at http://localhost:8000  [SQLite, no Redis/Postgres/ClamAV needed]
python manage.py runserver 0.0.0.0:8000
pause
