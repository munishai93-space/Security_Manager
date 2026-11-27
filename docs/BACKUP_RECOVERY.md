# Backup and recovery

## What must be backed up (and kept apart)
| Item | Why | Where to keep it |
|---|---|---|
| PostgreSQL dump | VMs, metadata, **encrypted** secrets, audit log | Off-server storage, encrypted |
| **Key files** (`keys/*.key`) | Without them every secret is unrecoverable | **Separate** offline encrypted copy (not with the DB backup) |
| CA private key (`ca.key`) | Needed to enroll new devices | Offline on your own computer, passphrase-protected |
| `app.env` | Config incl. proxy secret | Encrypted, with the key backup |

A database backup alone reveals no secret values; a key backup alone reveals nothing without the database. Keep them apart.

## Back up
```bash
pg_dump --format=custom security_manager > sm-$(date +%F).dump
gpg --symmetric --cipher-algo AES256 sm-$(date +%F).dump   # passphrase you will not lose; then delete the plain dump
```
Use `gpg` (an established tool); do not invent your own scheme. Copy keys with `tar` + `gpg --symmetric` the same way.

## Restore drill (run this quarterly; it was run once in development)
1. Create an empty database owned by the migrator role; `pg_restore --no-owner --role=sm_migrator` into it.
2. Grant the app role what the migrations grant (or restore into a freshly migrated database).
3. Point a test copy of the app at it with the **backed-up key** and reveal a known fake secret.
Expected: with the key it decrypts; without the key it fails closed (503, audited). Verified in dev.

## Key rotation
`vault_keys.py generate <dir> k2` -> set `ACTIVE_KEY_ID=k2` -> restart -> `vault_keys.py rewrap` -> keep `k1` until a
fresh backup of the re-wrapped data is verified, then retire it. Also rotate the *values* you store (`/secrets/{id}/rotate`).

## Disasters
- **Key lost, no backup:** stored secrets are gone. Re-issue the underlying credentials and re-enter them.
- **All devices lost:** sign a new device request with your offline CA, run `device_admin.py create-device` on the server.
- **Forgot the password:** `scripts/reset_password.py <email>` on the server (revokes all sessions, audited).
- **Device stolen:** Devices page -> Revoke (immediate), then rotate any secret that device could have revealed.
- **Server compromised:** treat every stored secret as exposed; rotate them at the source, new keys, new CA, rebuild.
