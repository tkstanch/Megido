@echo off
REM Windows: double-click start.bat
IF NOT EXIST .env copy .env.example .env
docker compose up --build -d
echo.
echo MEGIDO running at http://localhost:8000
echo Logs: docker compose logs -f web
pause
