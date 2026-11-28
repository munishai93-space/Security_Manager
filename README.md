# Security Manager

Security-first VM and credentials manager for **one user on registered devices** (V1).

- **Start here:** [`docs/HANDOVER.md`](docs/HANDOVER.md) (how to run and handle it), [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) (every function, step by step), then [`docs/LOCAL_TRIAL.md`](docs/LOCAL_TRIAL.md) (try it with fake data).
- Decisions and rationale: [`docs/SECURITY_DECISIONS.md`](docs/SECURITY_DECISIONS.md) · Threats: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- Going live: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) · Backups/recovery: [`docs/BACKUP_RECOVERY.md`](docs/BACKUP_RECOVERY.md)

## Layout
`backend/app` FastAPI app (auth, devices, VMs, secrets/vault, audit) · `backend/migrations` Alembic · `backend/tests` pytest ·
`frontend/` plain HTML/JS/CSS UI (no build step) · `scripts/` admin tools · `deploy/` proxy/systemd examples.

## Develop
```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest          # DB tests need TEST_DATABASE_URL / TEST_MIGRATION_DATABASE_URL (see scripts/dev_db_setup.sh)
```
No secrets belong in this repo. Use fake values only.
