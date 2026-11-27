# CLAUDE.md: Security Manager

Security-sensitive VM and credentials manager. V1 scope: one user, trusted devices,
VM/secret management, audit log. No multi-user RBAC, approvals, JIT or M2M in V1.

## Rules
- Never implement without explicit user approval. Plan first: files, packages, risks, then wait.
- Ask before: modifying files outside an approved plan, installs, deletions, DB changes, pushes, deploys, external access.
- Never run `git reset --hard`, force push, destructive DB commands or mass deletion without approval.
- Changes to auth, encryption, key management, DB architecture, secret storage, device identity, authorization or network need explicit approval (Problem, Options, Recommendation, Impact, Risks).
- No custom crypto, auth protocols, password hashing or token formats. Use mature libraries.
- Secrets never appear in code, git, logs, errors, URLs, browser storage, docs, fixtures or prompts. Use fake values only.
- Keep security controls server-side. Validate all input. Fail closed with generic errors.
- Add dependencies only after justification and approval.
- Never claim tests passed unless they were run.
- Keep dev, test and prod separate; no production credentials outside production.
- Do not create pull requests unless asked.

## Layout
- `backend/app`: FastAPI app. `backend/tests`: pytest. `docs/`: decisions and design.
