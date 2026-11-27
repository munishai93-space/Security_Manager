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
