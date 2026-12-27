# PrivacyGuard AI — Architecture

```mermaid
flowchart LR
    UI["React + Vite SOC Dashboard (Nginx :5173)"] --> API["FastAPI Gateway (:8000)"]
    API --> SEC["Security Headers + Correlation ID + Rate Limit"]
    SEC --> AUTH["HS256 JWT + JTI Revocation + RBAC"]
    AUTH --> PIPE["Normalizer -> DLP -> Injection Detector -> Risk/Policy Engine"]
    PIPE --> LLM["Provider Abstraction (Mock / Groq)"]
    PIPE --> AGT["Agent Firewall + Pydantic Tools + Human Approvals"]
    AUTH --> PG["PostgreSQL 16 (private, FORCE RLS, privacyguard_app)"]
    SEC --> REDIS["Redis 7 (private, atomic rate limit + JWT revocation)"]
    AUTH --> REDIS
```

## Request Lifecycle
1. Inbound request receives sanitized `X-Request-ID` and HTTP security headers (`nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy`, HSTS in non-dev).
2. `/api/auth/login` and `/api/gateway/evaluate` pass through the Redis-backed atomic fixed-window rate limiter (fail-closed HTTP `503` on backend outage; HTTP `429` with `Retry-After` when exhausted).
3. Authenticated routes verify HS256 JWT signature, expiry, `jti` revocation status (fail-closed `503` on store outage), and bind transaction-local `app.tenant_id` on PostgreSQL connections.
4. Gateway prompts pass Unicode NFKC/zero-width normalization, DLP redaction, prompt-injection detection, risk scoring, and policy evaluation **before** any LLM provider invocation.
5. Provider output is inspected before returning; audit logs store redacted metadata only.

## Data Isolation
- 19 tenant-owned tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY` with `tenant_id = current_setting('app.tenant_id', true)`.
- Runtime connects as restricted `privacyguard_app` (`NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEROLE`, `NOCREATEDB`).
- `public.auth_lookup_user_by_email(text)` (`003_auth_lookup_function.sql`) is a minimal `SECURITY DEFINER` function used strictly for pre-auth lookup by globally unique email.
