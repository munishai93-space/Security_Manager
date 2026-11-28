# Deploying on your own server

*Written from a tested dev environment; the steps below have **not** been run on a live server. Do a full dry run
with fake data before storing anything real.*

## 0. Rules that must hold
- Only the proxy listens publicly (443). App on 127.0.0.1:8000, PostgreSQL on localhost/private only.
- **MFA is not built yet** (owner decision). Until it is, the device certificate is the only second factor.
  Do not store production credentials you cannot afford to lose until you accept that risk in writing.
- Never commit or paste: key files, the CA key, `app.env`, passwords, the proxy secret.

## 1. Server
Linux, full-disk encryption, automatic security updates, firewall default-deny (allow 443; SSH only from your IP, key login).
Install: Python 3.12+, PostgreSQL 16, Caddy (or nginx), git.

## 2. Database (two roles, as in dev)
Create `sm_migrator` (owns the schema) and `sm_app` (runtime, no DDL) with strong random passwords, then a database owned by
`sm_migrator`. `scripts/dev_db_setup.sh` shows the exact grants (it is dev-only: change the database names and **never
use its fake passwords**). Run migrations as the migrator:
```bash
cd /opt/security-manager/backend
MIGRATION_DATABASE_URL=postgresql+psycopg://sm_migrator:<pw>@127.0.0.1/security_manager APP_DB_ROLE=sm_app alembic upgrade head
```

## 3. App
```bash
sudo useradd --system --home /opt/security-manager smapp
python3 -m venv .venv && .venv/bin/pip install -e .
sudo install -d -m 700 -o smapp -g smapp /etc/security-manager/keys
sudo -u smapp .venv/bin/python scripts/vault_keys.py generate /etc/security-manager/keys k1
```
Back up `keys/k1.key` **offline and encrypted** now (see BACKUP_RECOVERY.md). Copy `deploy/app.env.example` to
`/etc/security-manager/app.env`, fill it in, `chmod 640`, owner `root:smapp`. Install `deploy/security-manager.service`.
Check the key setup: `sudo -u smapp env $(cat /etc/security-manager/app.env | xargs) .venv/bin/python scripts/vault_keys.py check`.

## 4. Device CA (on YOUR computer, not the server)
`scripts/device_ca.sh init <dir-outside-repo>`; copy **only** `ca.crt` to the server (`/etc/caddy/device-ca.crt`).

## 5. Proxy
Use `deploy/Caddyfile.example`. Set the same `PROXY_SHARED_SECRET` in Caddy's environment. Verify from outside that
(a) a browser without a certificate is refused by TLS, and (b) port 8000 is not reachable from the internet.

## 6. First user and first device
```bash
sudo -u smapp env $(cat /etc/security-manager/app.env | xargs) PYTHONPATH=backend .venv/bin/python scripts/create_user.py 'CORP\yourname'   # or you@company.com: any email or domain ID, no spaces
sudo -u smapp env ... PYTHONPATH=backend .venv/bin/python scripts/device_admin.py create-device "My laptop"
```
On the Windows laptop run `scripts/windows/new-device-request.ps1`, sign the `.csr` with `device_ca.sh sign` on your computer,
run `install-device-cert.ps1`, then open `https://<host>/ui/enroll.html` and enter the code. Then sign in.

## 7. After go-live checks
Run `scripts/dev_trial.py`-style checks by hand: unknown device refused, wrong password refused, reveal asks for the password,
audit log shows each. Do a backup and a restore drill before trusting it.
