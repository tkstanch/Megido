# MEGIDO

## Run (any OS - Windows / macOS / Linux)
**Prerequisite:** Install Docker Desktop, then:

| OS | Command |
|---|---|
| Windows | Double-click `start.bat` |
| macOS / Linux | `./start.sh` |

Or manually: `cp .env.example .env && docker compose up --build`

Then open: **http://localhost:8000**

## Stop
`docker compose down`

## Notes
- Raw-socket OS fingerprinting / pcap capture need privileged mode on Linux.
  On Windows/macOS Docker Desktop those scans run degraded (connect-scan only)
  — the web UI, Manipulator, Tracer, and Intruder still work fully.
- Never commit `.env` — use `.env.example`.
