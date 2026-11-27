# Security Decisions (Phase 0 defaults, revisable before Phase 1)

| Area | Decision | Status |
|---|---|---|
| Backend | Python / FastAPI | Default, not yet confirmed |
| Database | PostgreSQL, private network | Planned |
| Passwords | Argon2id | Planned |
| MFA | TOTP first, WebAuthn in Phase 2 | Planned |
| Device trust | mTLS client certs + MFA | Needs explicit approval at Phase 3 |
| Secret encryption | Envelope encryption (AES-256-GCM DEK, KMS KEK) | Needs explicit approval at Phase 5 |
| KMS provider | Undecided | Open |
| Sessions | Server-side, HttpOnly cookies, no browser storage | Planned |
| Audit | Append-only, never records secret values | Planned |
