# Handover: how to handle this app

## What you have
A security-first VM and secrets manager for **one user on registered devices**:
- Web screens (light theme, sidebar): Dashboard, VMs (with IP history), Secrets (create, rotate, revoke, reveal), Devices (add as many trusted devices as you need), Audit log. Sign in with your email or domain ID.
- Only registered devices can reach it (client certificates). Password login with lockout. Reveal needs your password again,
  shows for 30 s, and is always logged. Secrets are encrypted (AES-256-GCM); the key is kept outside the database.
- Everything is tested (see "Proof" below). The real certificate flow, the proxy and the Windows scripts are **not yet
  tested on a live server**.

## Your path, in order
1. **Try it locally with fake data** (30 minutes): follow `docs/LOCAL_TRIAL.md`. Open the screens in a browser, break things.
2. **Read** `docs/SECURITY_DECISIONS.md` (every decision I made on your behalf) and `docs/THREAT_MODEL.md`. Veto anything you dislike.
3. **Dry-run the server setup with fake data**: `docs/DEPLOYMENT.md`. Do the backup + restore drill (`docs/BACKUP_RECOVERY.md`).
4. **Decide on MFA before real use** (see "Known gaps").
5. Only then store real secrets, starting with low-risk ones.

## Everyday use (full steps for every screen: `docs/USER_GUIDE.md`)
- Sign in from a registered laptop. Sessions end after 15 min idle (8 h max).
- Add VMs; when an IP changes, edit it and fill "IP change reason": history keeps previous/new IP, who, when.
- Store a secret in **Secrets**, link it to a VM. Never put credentials in VM notes (the app rejects obvious ones).
- Reveal: click Reveal, confirm your password, read/copy within 30 s. It hides itself.
- Rotate secrets on schedule (set "Rotate every N days"; the dashboard shows what is due).
- Check the **Audit log** now and then for `denied`/`failure` entries you do not recognise.

## Routine tasks
| Task | How |
|---|---|
| Add a device | Devices > Add a device (password check, one-time code); then the Windows request script, offline CA signing, `/ui/enroll.html`; steps are on the page (`device_admin.py create-device`, Windows request script, offline CA signing, `/ui/enroll.html`) |
| Lost/stolen device | Devices -> Revoke (immediate), then rotate secrets that device could have revealed |
| Forgot password | `scripts/reset_password.py <email>` on the server |
| Rotate the encryption key | `scripts/vault_keys.py generate` -> change `ACTIVE_KEY_ID` -> restart -> `vault_keys.py rewrap` |
| Back up | `docs/BACKUP_RECOVERY.md` (database and keys **separately**) |
| Update dependencies | `pip install -U ...` in a branch, run `pytest`, `bandit`, `pip-audit` (CI does this on every push) |
| Database upgrades | `alembic upgrade head` as the migrator role |

## Never do
- Never commit/paste key files, `ca.key`, `app.env`, passwords or the proxy secret (`.gitignore` blocks common names; CI runs gitleaks).
- Never expose port 8000 or PostgreSQL to the internet. Never copy the CA private key to the server.
- Never lose the key files: without them every stored secret is unrecoverable.
- Never use the trial/test passwords (they are public) for anything real.

## Known gaps and limits (be aware before real use)
1. **No MFA.** You chose to defer it. The device certificate is the second barrier; step-up re-asks the password. Adding WebAuthn
   later is the recommended next step (the session/step-up code is the place to plug it in).
2. **Not tested live:** Caddy config, Windows TPM scripts, systemd unit, real certificate enrollment end to end.
3. **Single machine trust:** a compromised unlocked laptop is a trusted device. The server holding both DB and keys is one
   failure domain; the `transit` provider (OpenBao) with the vault on a separate host is the stronger design (implemented against a
   fake server in tests, **not** against a real OpenBao).
4. **No password-change screen** (CLI reset only), no session list UI, no search, one secret -> one VM link, soft-delete only (data stays).
5. Server-side reveal timeout is enforced by the UI; Python cannot wipe memory; the audit log shows all events to the single user.
6. Not built (by design): multi-user/RBAC, approvals, JIT, machine-to-machine access, auto-rotation, SIEM.

## Proof (what was actually run)
Automated: `pytest` (127 tests: auth, devices, VMs, IDOR, injection, secrets, encryption, reveal flow, audit, UI guardrails),
`bandit`, `pip-audit`. A real-browser run (Chromium) drove login, VM + IP change, secret creation, step-up + reveal, 30 s auto-hide,
audit view, logout and an unregistered device. A backup/restore drill proved decrypt-with-key and fail-closed-without-key.
**Not run:** CI on GitHub, gitleaks, anything on Windows or a live server.
