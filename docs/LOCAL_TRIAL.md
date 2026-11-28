# Local trial guide (Windows)

Try the real app on your own computer, with **fake data only**. No passwords from you, no admin
rights, nothing changed in any PostgreSQL you may have installed.

## What you need (once)
- **Python 3.12+** (python.org, tick "Add python.exe to PATH") and **Git**.
- **PostgreSQL 16** installed with the defaults (postgresql.org). The trial only borrows its programs
  (`initdb`, `pg_ctl`) to create its *own private database* in the project folder (port 5544).
  You do not need to know or set the password of the installed one.

## Steps (Command Prompt or PowerShell, normal window, NOT "Run as administrator")
```
git clone -b claude/happy-clarke-ing421 https://github.com/munishai93-space/Security_Manager
cd Security_Manager
python -m venv .venv
.venv\Scripts\activate.bat          (PowerShell: .venv\Scripts\Activate.ps1)
pip install -e ".[dev]"
python scripts\dev_trial.py setup
python scripts\dev_trial.py serve
```
Run the lines **one at a time**. Your prompt starts with `(.venv)` once the environment is active, and you must
activate it again in every new window. When `serve` prints `Browser stand-in proxy: open http://127.0.0.1:8080/`,
open **http://127.0.0.1:8080/** and sign in with `trial@example.com` / `Trial-Fake-Passw0rd!` (fake, trial only).
Leave that window open while you use the app (Ctrl+C stops it).

### Use your own login (email or domain ID) instead of the fake one
```
python scripts\dev_trial.py user
```
It asks for your **Login ID** (for example `name@company.com` or `CORP\name`) and a password of at least 12 characters
(typed hidden, stored only as a hash). Restart nothing: just sign in with it. `python scripts\dev_trial.py user --default`
goes back to the fake login (needed for the scripted `demo`). This is a local trial: still use only fake data.

### Try "add multiple trusted devices"
`serve` also opens two extra stand-in devices: **http://127.0.0.1:8081/** and **http://127.0.0.1:8082/** (each acts as a
different device that is *not* trusted yet). In the app (port 8080) go to **Devices > Add a device**, create a code,
then on the new device open `http://127.0.0.1:8081/ui/enroll.html`, enter the code and sign in. Repeat with 8082.
`python scripts\dev_trial.py reset` frees those two devices so you can try it again.

Try: add a VM, change its IP with a reason, add a secret, click **Reveal** (it asks for your password and hides
the value after 30 s), open the **Audit log**.

## Next time
Open a new window, `cd` into the folder, activate `.venv`, then just `python scripts\dev_trial.py serve`.
The private database starts by itself. `python scripts\dev_trial.py stop` shuts it down.

## Other commands
```
python scripts\dev_trial.py demo             # scripted walk through every security rule (prints [OK] lines)
python scripts\dev_trial.py demo --lockout   # also triggers the failed-login lockout (then run: reset)
python scripts\dev_trial.py audit            # the audit log; never contains secrets
python scripts\dev_trial.py reset            # clear lockouts, sessions, pending + extra trial devices
```

## If something fails
| Message | Fix |
|---|---|
| `required Python packages are missing` | Activate `.venv` (prompt must start with `(.venv)`), then `pip install -e ".[dev]"` |
| `could not find PostgreSQL's programs` | Install PostgreSQL 16, or `set "PG_BIN=C:\Program Files\PostgreSQL\16\bin"` |
| `initdb failed ... administrative` | Use a normal window, not "Run as administrator" |
| `port 5544 busy` | `set TRIAL_PG_PORT=5545`, then `setup` again |
| `app exited during startup` | Close other copies of the helper (port 8000), read the error just above |
| `ACCESS DENIED` in the browser | You opened port 8000. Use **http://127.0.0.1:8080/** |

## What this does NOT cover
Real device certificates, a real reverse proxy and anything on a real server: see `docs/DEPLOYMENT.md`.
The helper plays the proxy (adds the trusted-device headers) and uses a throwaway key in `.trial_keys/`.
Never reuse the trial passwords or store real credentials here: login is password-only until MFA is added.
