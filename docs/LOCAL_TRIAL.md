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

## Try a second PHYSICAL device (phone or another PC on your network)
This uses real mutual TLS, the same design as production, so it stays safe: a device can only connect if it
holds a certificate that the trial CA signed. (Do **not** just open the port to your network without this:
the plain stand-in proxy would make every device on your Wi-Fi look like your trusted laptop.)

1. Stop `serve`, then start it in LAN mode:
   ```
   python scripts\dev_trial.py serve --lan
   ```
   It prints your LAN address, for example `https://192.168.1.25:8443/`. If Windows asks to allow Python through the
   firewall, allow **Private networks** only. Use this only on a network you trust.
2. In a second window (with `.venv` active) issue a certificate for the new device:
   ```
   python scripts\dev_trial.py device-cert "My phone"
   ```
   It creates a `.p12` file and prints a one-time import password. Copy the `.p12` and the trial CA file
   (`.trial_ca\ca.crt`, path printed by `serve --lan`) to the device (USB cable, a private share).
3. On the device, import them:
   - **Windows PC:** double-click the `.p12` (Current User, enter the password); double-click `ca.crt` and install it into
     *Trusted Root Certification Authorities*.
   - **Android:** Settings > Security > Install a certificate: the CA first, then the `.p12`.
   - **iPhone:** open both files and install the profiles, then Settings > General > About > Certificate Trust Settings
     and enable the trial CA.
4. In the app on your laptop go to **Devices > Add a device**, name it, confirm your password, and copy the code.
5. On the new device open `https://<your LAN address>:8443/ui/enroll.html` (pick the imported certificate if the
   browser asks), enter the code, then open `https://<your LAN address>:8443/` and sign in.
6. The new device appears as **trusted** under Devices. A device without a certificate cannot connect at all, and one
   with a certificate that is not enrolled only sees the enrollment page.

Notes: if your PC's address changes (another Wi-Fi) just restart `serve --lan`; it issues a new server certificate.
The trial CA key lives unprotected in `.trial_ca\` (git-ignored): treat that folder as private and delete it when you finish
(`rmdir /s .trial_ca`). In production the CA key stays offline (docs/DEPLOYMENT.md). Delete each `.p12` from shared places
once the device has it. Tested here with real certificates and a real browser; **not tested on a phone or Windows**.

## Next time
Open a new window, `cd` into the folder, activate `.venv`, then just `python scripts\dev_trial.py serve`.
The private database starts by itself. `python scripts\dev_trial.py stop` shuts it down.

## Other commands
```
python scripts\dev_trial.py demo             # scripted walk through every security rule (prints [OK] lines)
python scripts\dev_trial.py demo --lockout   # also triggers the failed-login lockout (then run: reset)
python scripts\dev_trial.py audit            # the audit log; never contains secrets
python scripts\dev_trial.py reset            # clear lockouts, sessions, pending + extra trial devices
python scripts\dev_trial.py serve --lan      # also allow certificate-holding devices on your network (see above)
python scripts\dev_trial.py device-cert "Phone"   # issue a certificate file for another device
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
