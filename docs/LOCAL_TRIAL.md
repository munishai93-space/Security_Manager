# Local trial guide (Windows, PowerShell)

Try the app on your own computer, with **fake data only**. There are no web screens yet:
you drive the API through a helper script that shows each security rule working.
*Written for Windows; the helper was tested on Linux only. Tell us if a step fails.*

## 1. Install once
- **Python 3.12 or newer**: python.org (tick "Add python.exe to PATH").
- **Git**: git-scm.com.
- **PostgreSQL 16**: postgresql.org. Remember the password you set for the `postgres` user.

## 2. Get the code
```powershell
git clone -b claude/happy-clarke-ing421 https://github.com/munishai93-space/Security_Manager
cd Security_Manager
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```
If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope Process RemoteSigned` and retry.

## 3. Create the trial database (once)
Use your own PostgreSQL admin password. It is read from your shell and never stored:
```powershell
$env:PGPASSWORD = "your-postgres-admin-password"
python scripts/dev_trial.py setup
Remove-Item Env:PGPASSWORD
```
This creates a separate `security_manager_trial` database, two limited roles, one fake user
(`trial@example.com` / `Trial-Fake-Passw0rd!`) and one fake trusted "laptop".

## 4. Start the app (window 1, leave it open)
```powershell
python scripts/dev_trial.py serve
```

## 5. Watch the rules work (window 2)
Open a second PowerShell, `cd` into the folder, activate `.venv` again, then:
```powershell
python scripts/dev_trial.py demo
```
You'll see `[OK]` lines for: unknown devices denied, wrong password vs unknown user giving the
same answer, login, cookie flags, a stolen cookie failing on another device, logout, and enrolling
a new device with a one-time code.

More commands:
```powershell
python scripts/dev_trial.py demo --lockout   # also triggers the failed-login lockout (429)
python scripts/dev_trial.py audit            # the audit log: what happened, never any passwords
python scripts/dev_trial.py reset            # clears lockouts/sessions so you can try again
```

## 6. Run the automated tests (optional)
```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://sm_app:<app-pw>@localhost/security_manager_test"
$env:TEST_MIGRATION_DATABASE_URL = "postgresql+psycopg://sm_migrator:<mig-pw>@localhost/security_manager_test"
pytest
```
These need a `*_test` database created with the roles in `scripts/dev_db_setup.sh`; skip this on a first try.

## What this does NOT cover yet
- Real device certificates: the helper plays the part of the proxy by adding the two headers
  (`X-Proxy-Auth`, `X-Client-Cert-Fingerprint`). The real proxy, the CA and the Windows TPM
  scripts are in `deploy/` and `scripts/windows/` and still need a real-server test.
- VM and secret management: Phases 4 and 5.

## Safety
Trial values are fake and public on purpose. Never reuse these passwords or store real
credentials in this setup: login is password-only until MFA is added.
