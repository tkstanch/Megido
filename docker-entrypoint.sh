#!/bin/sh
set -e
if [ -n "$DB_HOST" ]; then
  echo "Waiting for DB $DB_HOST..."
  python -c "
import socket, time, os
host = os.environ.get('DB_HOST', 'db')
port = int(os.environ.get('DB_PORT', '5432'))
for i in range(30):
    try:
        s = socket.create_connection((host, port), timeout=2)
        s.close()
        print('DB ready')
        break
    except Exception:
        time.sleep(2)
"
fi
python manage.py migrate --noinput 2>/dev/null || true
python manage.py collectstatic --noinput 2>/dev/null || true
exec "$@"
