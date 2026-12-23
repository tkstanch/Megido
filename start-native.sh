#!/bin/bash
# Native: no Docker. macOS / Linux: ./start-native.sh
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
export USE_SQLITE=true
export USE_IN_MEMORY_CHANNELS=true
export CELERY_TASK_ALWAYS_EAGER=true
export DEBUG=True
export SECRET_KEY="${SECRET_KEY:-dev-only-change-me}"
python manage.py migrate --noinput
echo ""
echo "MEGIDO (native) at http://localhost:8000  [SQLite, no Redis/Postgres/ClamAV needed]"
python manage.py runserver 0.0.0.0:8000
