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
