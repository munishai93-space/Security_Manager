# User guide: every function, step by step

Open the app at your address (trial: **http://127.0.0.1:8080/**). The **sidebar** on the left has
**Dashboard · VMs · Secrets · Devices · Audit log**; at the bottom it shows who is signed in and **Log out**
(on a phone the sidebar becomes a bar across the top).

## 1. Sign in and out
1. Open the address. Enter your **Login ID** (your email or domain ID, for example `name@company.com` or `CORP\name`; capitals do not matter) and **Password**, click **Sign in**.
2. Wrong password: a generic "Invalid credentials" (it never says which part was wrong).
   5 failed attempts lock sign-in for 1 minute; each further failure doubles the wait (max 1 hour).
3. You are signed out after 15 minutes without activity (8 hours maximum). Click **Log out** to end the session at once.

## 2. Dashboard
Shows four counts (active VMs, active secrets, secrets needing attention, trusted devices; click a count to open
its page) and the list **Expiring or due for rotation (14 days)** (click a name to open it).
Activity history is in the **Audit log**, not here.

## 3. VMs
**Add a VM**
1. **VMs** > click **Add a VM** to open the form.
2. Fill **Name**, **Hostname**, **IP address**, choose **Environment** (development, test, staging, production).
   Optional: **OS**, **Application**, **Owner / team**, **Notes**.
3. Click **Add VM**. You land on the VM's page.
   - Notes must not contain passwords or keys (the app refuses text like `password=...`): store those under **Secrets**.
   - Two VMs may share an IP: you get a warning, not an error.

**Find VMs**: on **VMs** choose **Environment** and/or **Status**, click **Filter**.

**Edit a VM or change its IP**
1. Click the VM's name in the table.
2. Change any field. If you change **IP address**, type why in **IP change reason**.
3. Click **Save changes**. The **IP address history** table now shows previous IP, new IP, when, and the reason.

**Disable / enable**: on the VM page click **Disable** (the VM stays listed as *disabled*) or **Enable**.

**Delete**: click **Delete** and confirm. The VM disappears from lists but its history is kept for the audit trail.
A VM that still has secrets attached cannot be deleted: delete or unlink those secrets first.

## 4. Secrets
**Add a secret**
1. **Secrets** > **Add a secret**.
2. Fill **Name**, choose **Type** (password, database, api_key, access_token, ssh, private_key, certificate,
   service_account, custom) and **Environment**. Optional: **VM** to link it to, **Expires**, **Rotate every N days**.
3. Enter **Secret value**. It is masked as you type; for ssh, private_key, certificate and service_account the box is
   multi-line so you can paste a whole key.
4. Click **Save secret**. The value is encrypted before it is stored and is never shown again on this page.

**Reveal a secret** (every reveal is logged)
1. Open the secret and click **Reveal value**.
2. Enter your password under **Confirm your password to reveal** and click **Confirm and reveal**.
   (Your confirmation stays valid for 5 minutes; wrong passwords count toward the sign-in lockout.)
3. The value appears with a countdown **Hides in 30s**. Use **Copy** if needed, or **Hide now**.
   It also clears when the time ends, when you open another page, or when you switch to another tab.
4. Limits: at most 10 reveals per minute; a revoked secret cannot be revealed.

**Edit details**: open the secret, change **Name / Environment / VM / Expires / Rotate every N days**, click **Save details**.

**Rotate (new value)**: open the secret, under **Rotate value** enter **New secret value**, click **Save as new version**.
The **Versions** table keeps the history (v1, v2, ...); only the newest is current.

**Revoke**: **Danger zone** > **Revoke** > confirm. It can no longer be revealed until you rotate it (which re-activates it).

**Delete**: **Danger zone** > **Delete** > confirm (the secret is hidden from lists; the audit trail keeps the event).

**Find secrets**: on **Secrets** choose **Environment** and/or **Type**, click **Filter**. Expired secrets show an `expired` badge.

## 5. Devices (add as many trusted devices as you need)
- **Devices** lists every device with its status (trusted / pending / revoked), registration time and last seen.
- **Add a device**
  1. Under **Add a device** type a **Device name** (for example `Office laptop`) and click **Create enrollment code**.
  2. Enter your password when asked (**Confirm**). This protects against someone using an unattended session.
  3. A **one-time enrollment code** appears (shown only now, valid 15 minutes, works once). Click **Copy code** if needed.
  4. On the new device: it must already have its certificate installed (see `docs/DEPLOYMENT.md`). Open
     `<your address>/ui/enroll.html`, enter the code, then sign in there.
  5. Back here click **Done**. The device now shows as **trusted**.
  Repeat for each device. Up to 10 devices can be pending at once.
  (Trial on a real second device such as a phone: see "Try a second PHYSICAL device" in `docs/LOCAL_TRIAL.md`.)
- **Cancel** a pending device (never enrolled) or **Revoke** a trusted one: the button next to it, then confirm.
  Revoking blocks the device at once and ends its sessions. After revoking a lost device, rotate any secret it could have revealed.
- Why a certificate too? The code only proves *you* approved the device; the certificate (made on the device, signed by
  your offline CA) is what proves it is *that* device. Both are needed.

## 6. Audit log
1. Open **Audit log**. Each row: time, action, result (success / failure / denied / attempt), resource, source address.
2. Filter by **Action** (for example `secret_reveal`, `login`, `ip_change`) and/or **Result**, click **Filter**.
3. Click **Older events** for the next page.
The log is append-only and never contains passwords or secret values. Look for unexpected `denied` or `failure` rows.

## 7. Trial helper commands (local trial only)
```
python scripts\dev_trial.py serve            # start the app + the 8080 stand-in proxy
python scripts\dev_trial.py demo             # scripted run through every security rule
python scripts\dev_trial.py demo --lockout   # also triggers the lockout (then run: reset)
python scripts\dev_trial.py audit            # print the latest audit events
python scripts\dev_trial.py user             # set YOUR login ID and password (hidden prompt)
python scripts\dev_trial.py reset            # clear lockouts, sessions, pending + extra trial devices
python scripts\dev_trial.py stop             # stop the private trial database
```

## Messages you may see
| You see | It means |
|---|---|
| `ACCESS DENIED` | The device is not registered/trusted (trial: you opened port 8000; use 8080) |
| Too many attempts | Sign-in/password check locked temporarily; wait and retry |
| Invalid credentials | Wrong login ID or password (deliberately not specific) |
| step_up_required / Confirm your password | Reveal needs your password again |
| VM still has secrets attached | Remove or delete its secrets before deleting the VM |
| Conflict | That name already exists |
