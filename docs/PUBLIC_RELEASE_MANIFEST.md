# PrivacyGuard AI — Curated Public Release Manifest

**Date:** 2026-12-26
**Branch:** `feature/privacy-boundary-hardening`
**Base Commit (`HEAD`):** `691b0b48e066893d375616b801a9b3bc40dcd70b` (existing tag `v1.0.0-rc1` still points here — cut **`v1.0.0-rc2`** on the new commit)
**Original Candidate Count (prior handoff):** `245` *(contained a clean-clone bug: omitted `examples/`!)*
**Critical Clean-Clone Catch:** `Dockerfile.backend:13` (`COPY examples ./examples`), `app/web_search.py:1-2`, and `tests/test_prompt_injection.py:13-14` **require** `examples/adversarial_pages.py` and `examples/benign_pages.py`. Both are now restored as **REQUIRED**.

---

## Category Counts (Reconciled)

| Category | Count | Summary |
|---|---|---|
| **A. Essential application files** | **88** | `app/` (35), `backend/` (16), `frontend/src` + config (37) |
| **B. Infrastructure & migrations** | **10** | `.gitignore`, `.env.example`, `README.md`, `requirements.txt`, `alembic.ini`, `Dockerfile.backend`, `Dockerfile.frontend`, `docker-compose.yml`, `alembic/` (2) |
| **C. Required runtime examples (`Dockerfile.backend` COPY)** | **2** | `examples/adversarial_pages.py`, `examples/benign_pages.py` *(newly restored!)* |
| **D. Automated tests** | **38** | `tests/*.py` |
| **E. Evaluation assets & benchmark evidence** | **13** | `evaluation/` (11), `reports/security_evaluation/phase12_2_v12.2.0_ae1421cf.json` & `.md` (2) |
| **F. Core external-facing documentation** | **12** | Listed below (zero personal Windows paths) |
| **G. Maintained host verification scripts** | **8** | `scripts/` excluding `reset_pg_credentials.ps1` |
| **Total Curated Public Release Set** | **171** | **Clean, reproducible, zero personal machine paths** |
| **Optional (historical phase reports)** | **76** | Historical `docs/PHASE_*.md`, `FINAL_*` engineering logs (19 contain personal Windows profile paths — omit from initial public commit or scrub paths first) |
| **Explicitly Excluded (local/unsafe/legacy)** | — | `.env`, `backend/.env`, `data/privacyguard.db`, `report/`, `fix_main.py`, `create_report.py`, `scripts/reset_pg_credentials.ps1`, `.venv/`, `frontend/node_modules/`, `frontend/dist/`, `__pycache__/`, `.pytest_cache/` |

*(Note: `171` curated files vs `245` prior = `245 - 76` historical docs `+ 2` restored `examples/*.py` = **`171`** exact reconciliation!)*

## F. Core External-Facing Documentation (`12` files)
1. `docs/ARCHITECTURE.md`
2. `docs/SECURITY_MODEL.md`
3. `docs/THREAT_MODEL.md`
4. `docs/DEPLOYMENT_GUIDE.md`
5. `docs/BACKUP_AND_RECOVERY.md`
6. `docs/OPERATIONS_RUNBOOK.md`
7. `docs/PRODUCTION_CHECKLIST.md`
8. `docs/KNOWN_LIMITATIONS.md`
9. `docs/DEMO_WALKTHROUGH.md`
10. `docs/LICENSE_DECISION.md`
11. `docs/RELEASE_NOTES_v1.0.0-rc1.md`
12. `docs/PUBLIC_RELEASE_MANIFEST.md`

*(Plus `docs/PUBLIC_REPOSITORY_QUALITY_AUDIT.md` and `docs/FINAL_STAGING_PLAN.md` if you wish to include the final audit record.)*

## Secret-Pattern Scan Notes (Synthetic Test Vectors Only)
High-signal regex scan detected synthetic placeholder patterns in **zero** production config files and **7** test/evaluation files (intentional DLP test vectors, never real credentials):
- `GROQ_KEY`-like synthetic patterns: `app/security/evaluation/benchmark_dataset.py`, `app/security/evaluation/runner.py`, `tests/test_phase10_1_integration.py`, `tests/test_phase12_multilingual_adversarial.py`, `tests/test_phase13_2_security_hardening.py`, `tests/test_security_phase10.py`.
- `OPENAI_KEY`-like synthetic pattern: `tests/test_phase14_e2e_integration.py`.
- `PRIVATE_KEY` synthetic header: `app/security/evaluation/benchmark_dataset.py`, `tests/test_phase12_multilingual_adversarial.py`.

## Owner Review Required
1. **License:** No `LICENSE` exists (`docs/LICENSE_DECISION.md`). Confirm rights to all included code before selecting MIT / Apache-2.0 / All Rights Reserved.
2. **Existing tag `v1.0.0-rc1`:** Still points to prototype commit `691b0b4`; use **`v1.0.0-rc2`** for the new commit.
3. **Personal Windows paths:** **19** historical docs contain personal Windows profile path links — kept in the Optional/excluded-from-initial-commit historical set above.
