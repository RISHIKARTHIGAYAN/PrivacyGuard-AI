# PrivacyGuard AI — Security Model

- **Authentication:** PBKDF2-SHA256 (120,000 iterations) password hashing, HS256 JWTs with `jti`, `iat`, `exp`, `sub`, `tenant_id`, `role`. `POST /api/auth/logout` revokes tokens by SHA-256 hash of `jti` in Redis (TTL-bounded; raw JWTs are never stored).
- **RBAC:** Six roles (`super_admin`, `tenant_admin`, `security_analyst`, `ai_operator`, `auditor`, `viewer`) enforced via `require_permission(...)` dependencies on every protected route.
- **Tenant Isolation:** Transaction-local `set_config('app.tenant_id', :tid, true)` bound on every tenant-scoped DB transaction, backed by PostgreSQL `FORCE ROW LEVEL SECURITY` on all 19 tenant-owned tables.
- **AI Safety Pipeline:** NFKC normalization + zero-width stripping, DLP redaction (email, phone, PAN, UPI, Aadhaar-like, API keys, DB URIs, etc.), heuristic prompt-injection detection, risk scoring, policy engine, and output inspection.
- **Agent Firewall & Approvals:** Allowlisted tools, Pydantic validation, segregation of duties (no self-approval), TTL expiry, idempotency table, atomic state transitions.
- **Fail-Closed Defaults:** Production startup refuses missing/weak `PRIVACYGUARD_SECRET_KEY`, missing/SQLite/admin `DATABASE_URL`, and missing `REDIS_URL` for rate limiting and token revocation.
