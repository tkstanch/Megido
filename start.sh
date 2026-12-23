#!/bin/bash
# macOS / Linux: ./start.sh
set -e
[ -f .env ] || cp .env.example .env
docker compose up --build -d
echo ""
echo "MEGIDO running at http://localhost:8000"
echo "Logs: docker compose logs -f web"
