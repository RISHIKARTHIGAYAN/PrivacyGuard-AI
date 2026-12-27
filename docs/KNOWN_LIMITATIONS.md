# PrivacyGuard AI — Known Limitations

1. **Browser E2E automation intentionally excluded:** Playwright/Chromium browser E2E testing is explicitly excluded from the project scope by decision (not a failed test). Frontend production build verification (`npm --prefix frontend run build`) confirms TypeScript compilation and Vite bundling only; browser interaction workflows are not claimed E2E verified.
2. **Live Groq completion test (optional):** Readiness reports `provider=groq:real` and `api_key_configured=true`. An actual live completion request against Groq has not been recorded in this certification pass.
3. **Local Docker environment mode:** The local Compose `.env` runs with `PRIVACYGUARD_ENV=development`; switch to `production` with a strong secret and strict CORS origins before any external deployment.
4. **Heuristic AI security limits:** Regex/heuristic DLP and prompt-injection rules reduce risk but cannot guarantee universal detection against novel adversarial phrasing.
5. **Demo credentials on LoginPage (dev/demo only):** `frontend/src/pages/LoginPage.tsx` gates demo credentials behind `import.meta.env.DEV || import.meta.env.VITE_DEMO_MODE === 'true'`. Production RC1 builds exclude them (`DEMO_PW_IN_DIST=false`).
6. **Per-tenant `rate_limit_rpm`:** Stored in `tenant_settings` and editable via Settings UI, not yet dynamically read by `rate_limit_middleware`.
7. **Frontend bundle optimization completed:** Route-level `React.lazy()` code splitting reduced the initial JS chunk from `712.55 kB` to **`246.80 kB`** (`78.90 kB` gzip) with **`0` Vite warnings** in the recorded RC1 build.
8. **Sandboxed agent tools:** Customer-support refund/order/ticket tools execute against the repository's internal database sandbox, not an external payment processor.
9. **No external production deployment:** Release certification covers the local Docker Compose runtime and offline test suites; no public cloud deployment has been performed.
