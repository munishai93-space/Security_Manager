# Security Decisions (Phase 0 defaults, revisable before Phase 1)

| Area | Decision | Status |
|---|---|---|
| Backend | Python / FastAPI | Default, not yet confirmed |
| Database | PostgreSQL with separate roles: `sm_migrator` (schema owner) and `sm_app` (runtime, no DDL; audit table SELECT/INSERT only). Approved. | Implemented (Phase 1) |
| Passwords | Argon2id | Planned |
| MFA | TOTP first, WebAuthn in Phase 2 | Planned |
| Device trust | mTLS client certs + MFA | Needs explicit approval at Phase 3 |
| Secret encryption | Envelope encryption (AES-256-GCM DEK, KMS KEK) | Needs explicit approval at Phase 5 |
| KMS provider | Undecided | Open |
| Sessions | Server-side, HttpOnly cookies, no browser storage | Planned |
| Audit | Append-only, never records secret values | Planned |

## Audit log (Phase 1)
Append-only `audit_event`: DB grants plus triggers block UPDATE/DELETE/TRUNCATE; rows are SHA-256 hash-chained for tamper evidence (a superuser can still tamper, but `verify_chain` detects it). Only fixed short fields are accepted and secret-like values are rejected. Audit write failures raise and callers must fail closed.

## Authentication (Phase 2, approved)
- Password-only login for now (MFA deferred by the owner). **No real secrets or production data may be stored until MFA and device trust exist.**
- Argon2id via argon2-cffi; unknown users get a dummy verification and the same generic error.
- Server-side sessions: random token in an HttpOnly, Secure, SameSite=Strict cookie; only its SHA-256 hash is stored. Idle timeout 15 min, absolute 8 h, revoked on logout.
- Lockout: 5 failures per account (20 per IP), 1 min doubling to a 1 h cap; persisted in `login_throttle`. Temporary lock can be used to annoy the owner; accepted trade-off.
- Cross-origin unsafe requests rejected; security headers on all responses. Client IP is taken from the socket until a trusted-proxy phase.
- Audit writes are required: if the audit write fails, login/logout fail closed.

## Device trust (Phase 3, approved)
- Device identity = SHA-256 fingerprint of a client certificate signed by our private CA (ECDSA P-256), verified by the reverse proxy (mTLS, `require_and_verify`). Windows devices create the key inside the TPM, non-exportable, and send only a CSR.
- The CA **private key stays offline on the owner's computer**; the server holds only `ca.crt`.
- The proxy passes the fingerprint plus a shared secret header; the app trusts the header only when the secret matches (constant-time) and fails closed when none is configured. The app must be reachable only through the proxy.
- Every route except `/health` requires a *trusted* device; unknown/revoked/malformed identities get a generic `ACCESS DENIED` (reason goes to the audit log only).
- Enrollment: server-side `device_admin.py create-device` issues a one-time code (15 min, stored as a hash). `/devices/enroll` accepts only unregistered fingerprints, rate-limited.
- Sessions are bound to the device that created them; revoking a device revokes its sessions immediately. Device operations are owner-scoped (IDOR-safe).
- Residual risk: malware on a trusted device can use its TPM key; a stolen unlocked laptop is a trusted device. Windows scripts and the Caddy example are **not yet tested on real systems**.

## Working agreement note
On 2026-11-27 the owner asked for the V1 build to continue without per-phase approval requests. Decisions made under that instruction are recorded in this file for later review. `CLAUDE.md` was intentionally left unchanged; the owner can edit it if the rules there should change.

## VM management (Phase 4)
- Owner-scoped everywhere (foreign or unknown IDs both return 404). PATCH uses a strict schema (`extra=forbid`) and a service-level whitelist, so status/owner/deleted_at can't be mass-assigned.
- IPs validated with the standard `ipaddress` module (unspecified/multicast rejected); hostnames/names use strict patterns; notes may not contain secret-like text. Validation errors never echo submitted values.
- IP history (`vm_ip_history`) is append-only (grants + trigger), records previous/new IP, who, when, context; the initial assignment is recorded too. IP values are deliberately kept out of the audit log; the audit log records `ip_change` events by VM id only.
- Delete is a soft delete (the app role has no DELETE on `vm`); a deleted name can be reused. Phase 5 must block deleting a VM that still has secrets attached.
- Two VMs may share an IP (response carries a warning). Environments: development, test, staging, production.

## Secret storage and reveal (Phases 5 and 6, built under the owner's standing instruction)
**Encryption design (answers to the 8 questions in the original brief)**
1. *What is encrypted:* only secret values. Metadata (names, types, VM links) stays queryable and is protected by access control.
2. *Where:* in `app/vault/crypto.py`, inside the app process, before anything reaches the database. AES-256-GCM from the `cryptography` library; fresh random 256-bit DEK and 96-bit nonce per version; AAD = secret id + version, so rows cannot be swapped.
3. *Where keys live:* the KEK is **not** in the database or repo. Own-server default = `file` provider: root/service-user-only key files in `KEYRING_DIR` (mode 600, refuses open permissions). Stronger option = `transit` provider (OpenBao/Vault): the KEK never leaves the vault. Choose per deployment via `KEY_PROVIDER`.
4. *Key protection:* file mode 600 in a 700 directory owned by the service user, separate from the DB host if possible; Transit token from the environment. Keys are generated by the owner with `scripts/vault_keys.py` — **no key was generated or committed by the build**.
5. *Rotation:* new key id -> set `ACTIVE_KEY_ID` -> `vault_keys.py rewrap` re-wraps every DEK (ciphertext untouched). Secret *values* rotate via `/secrets/{id}/rotate` (new version; history kept).
6. *Backup/recovery:* DB backups hold only ciphertext + wrapped DEKs. **Losing the key files = losing every secret.** Keep an encrypted offline copy of every key (separate from DB backups) and test a restore.
7. *Key unavailable:* reveal returns a generic 503, the failure is audited, nothing partial is returned; metadata and VM management keep working.
8. *Decrypt only when authorized:* `decrypt_current` is called only from the reveal endpoint after: device gate -> session (bound to device) -> owner scope -> password **step-up within 5 min** -> reveal rate limit (10/min) -> audit "attempt" committed **before** decryption -> decrypt -> audit "success" (if this audit write fails, the value is not returned).
- DB hardening: `secret_version` ciphertext/nonce are immutable (trigger, even for the schema owner); the app role may only update `wrapped_dek`, `key_id`, `revoked_at`; no DELETE on secrets (soft delete).
- Values only ever travel in POST bodies/responses (never URLs/query strings), are `SecretStr` in the API layer, are never logged or audited, and error responses never echo submitted values.
- Step-up is a password re-check (MFA is deferred by the owner); when MFA exists it should replace this.
- Known limits: Python cannot reliably wipe secrets from memory; a fully compromised app process can reveal secrets one at a time (each audited); the 30 s reveal timer is enforced by the UI, the server only hints it. A secret links to at most one VM in V1 (a join table can replace `vm_id` later).
