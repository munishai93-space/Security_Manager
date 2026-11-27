# Threat model summary (V1)

| Threat | Control | Status | Residual risk |
|---|---|---|---|
| Stolen/guessed password | Argon2id, lockout with backoff, device certificate required | Built, tested | Password is the only user factor (MFA deferred) |
| Unknown device | mTLS at proxy + registry check in app, generic ACCESS DENIED, audit | Built; proxy example untested live | Malware on a trusted device |
| Stolen session cookie | HttpOnly/Secure/SameSite=Strict, device-bound, 15 min idle / 8 h max, server revocation | Built, tested | Live hijack on a compromised device |
| Forged proxy headers | Shared secret, constant-time check, fail closed, app only on localhost | Built, tested | Misconfigured network exposing port 8000 |
| DB theft / backup theft | AES-256-GCM envelope encryption, KEK outside DB | Built, tested | Attacker who also gets the key files |
| App compromise | Least-privilege DB role, immutable ciphertext, no bulk decrypt API, audited step-up reveal, 10/min limit | Built, tested | Attacker in the app can reveal one secret at a time |
| Secret leakage (logs, errors, URLs, storage) | SecretStr, redaction filter, POST-only, no echo of inputs, UI storage ban test, no-store | Built, tested | Developer mistakes in future changes (guard tests exist) |
| IDOR/BOLA | Owner-scoped queries everywhere; foreign IDs return 404 | Built, tested | Multi-user will need review |
| Injection / XSS / CSRF | Parameterized SQL, strict validation, no innerHTML, strict CSP, origin check + SameSite | Built, tested | Browser zero-days |
| Audit tampering | Append-only grants + triggers, hash chain | Built, tested | DB superuser can disable triggers (chain detects it) |
| Supply chain | Few pinned deps, pip-audit + bandit + gitleaks in CI, no npm | Built | New CVEs over time: re-run audits |
| Key/CA loss | Backup runbook, restore drill | Documented, drilled in dev | Human process |

Not in V1 (by design): multi-user/RBAC, approvals, JIT, M2M, automatic rotation, SIEM, anomaly detection, MFA.
