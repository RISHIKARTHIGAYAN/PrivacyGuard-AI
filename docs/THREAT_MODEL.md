# PrivacyGuard AI — Threat Model

## 1. Assets
- Multi-tenant customer and operational records (19 tenant-owned PostgreSQL tables).
- User credentials (PBKDF2-SHA256 hashes), HS256 JWT signing keys, Groq API keys.
- Prompts, retrieved untrusted content, LLM responses, and agent tool arguments.
- Audit logs, policy versions, and human approval state transitions.

## 2. Trust Boundaries
1. **Browser / API Client → FastAPI Gateway:** Untrusted input, bearer tokens, rate-limit boundary.
2. **Gateway → LLM Provider (Mock / Groq):** External boundary; PII/secrets must be redacted or blocked before transmission.
3. **Gateway → Agent Tool Executor:** Privileged action boundary; allowlist, Pydantic validation, RBAC, and human approval required.
4. **Application Role (`privacyguard_app`) → PostgreSQL 16:** Enforced by `ENABLE` + `FORCE ROW LEVEL SECURITY` using transaction-local `app.tenant_id`.
5. **Pre-Auth Login → `auth_lookup_user_by_email`:** Narrow `SECURITY DEFINER` boundary owned by `privacyguard_auth_lookup` (`NOLOGIN`, `NOSUPERUSER`, column-level `SELECT` only).
6. **Gateway → Redis 7:** Distributed rate limiting and hashed JWT revocation keys (fail-closed in production).

## 3. Threat Scenarios & Mitigations

| Threat | Existing Control | Residual Risk |
|---|---|---|
| Cross-tenant data access | Transaction-local `app.tenant_id`, 19 forced-RLS tables, `privacyguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`), API-level tenant checks | Depends on keeping `002b` + RLS policies intact on every new table |
| Privilege escalation via pre-auth function | Dedicated `NOLOGIN`, `NOSUPERUSER`, `NOINHERIT` owner `privacyguard_auth_lookup`, fixed `search_path`, column-level `SELECT`, `privacyguard_app` not a member | `BYPASSRLS` is required on owner for forced-RLS pre-auth lookup |
| Stolen JWT reuse after logout | `jti` claim + Redis SHA-256 revocation key with bounded TTL, enforced on HTTP & WebSocket (`1008`), fail-closed `503` on store outage | Revocation checks depend on Redis availability |
| Credential stuffing / abuse | Redis atomic fixed-window rate limiter (`429` + `Retry-After`), constant-time PBKDF2 compare, uniform `401` anti-enumeration | Per-tenant `rate_limit_rpm` is not yet dynamically wired |
| PII / secret leakage to LLM | NFKC + zero-width normalization, DLP redaction/blocking before provider call, output inspection, redacted audit previews | Heuristic regexes cannot catch every novel obfuscation |
| Prompt injection / role spoofing | Injection detector, risk scoring, policy engine, untrusted-content framing, fail-closed blocking | Not immune to novel adversarial phrasing; defense-in-depth required |
| Unauthorized or duplicate agent action | Tool allowlist, Pydantic validation, RBAC, segregation of duties (no self-approval), atomic conditional updates, idempotency table | Sandbox tools simulate external refund/order systems |
| Clickjacking / MIME sniffing / header injection | `nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy`, HSTS (non-dev), sanitized `X-Request-ID` | TLS termination requires reverse proxy in production |

> Note: This threat model is an internal engineering review and does not replace an independent third-party penetration test.
