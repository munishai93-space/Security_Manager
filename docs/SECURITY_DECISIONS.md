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
