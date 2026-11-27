# Security Manager

Security-first VM and credentials manager (V1: single user, trusted devices).
Status: Phase 0 (foundations). No secrets belong in this repo; use fake values only.

## Run (development)
```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
uvicorn app.main:app --app-dir backend
```
Copy `.env.example` to `.env` (git-ignored) for local settings.
