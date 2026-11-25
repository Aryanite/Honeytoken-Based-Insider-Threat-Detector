# HITD Security Assessment

## 1. Automated Test Suite (`docs/evidence/m7_full_pytest.log`)
All **23** unit, integration, and security tests pass (`23 passed in 13.95s`):
- **Token Safety & Path Traversal (`tests/unit/test_m3_tokens_and_safety.py`)**: 4,000 generated tokens (1,000 per type) passed zero-violation regex, domain allowlist (`.invalid`/`.example`), and internal-secret exclusion checks. Path traversal (`..`, null bytes, outside absolute paths, root target, symlink escapes) rejected with `400`.
- **Auth, RBAC & Audit Chain (`tests/unit/test_m4_security.py`, `tests/integration/test_m4_rbac_audit_retention.py`)**: Argon2id hashing, JWT tampering/expiration (`401`), collector HMAC-SHA256 + ±300s replay rejection, 3-role RBAC (`admin`, `analyst`, `viewer`) enforced (`403`), and SHA-256 `audit_log` chain tamper detection verified.
- **Injection, Payload & Rate-Limit Hardening (`tests/security/test_m7_security.py`)**: SQL injection payloads on `/api/v1/events` and `/api/v1/incidents` query filters parameterized safely; malformed schemas rejected (`422`); oversized events rejected (`413`); newline/control-character log injection stripped; web decoy rate limit enforced (`429`).

## 2. Static & Dependency Audits
- **`ruff` (`docs/evidence/ruff.log`)**:
  - `F401` (unused `Field` import in `config.py`): **Fixed**.
  - `B008` (FastAPI `Depends()` in function defaults): standard FastAPI dependency-injection idiom, ignored in `backend/pyproject.toml`.
  - `S105` (hardcoded password string heuristic): triggered as false positives on `token_type == "db_decoy"` / `"web_decoy"` comparisons (`auth.py`, `honeytokens.py`, `web_decoy.py`) and development-only fallback defaults in `config.py` (which must be overridden via `.env` in production).
- **`bandit -r backend/app -x backend/tests` (`docs/evidence/bandit.log`)**:
  - **0 High**, **0 Medium** issues across 3,318 LOC.
  - Low `B101` (`assert` in `audit_service.py` and `ingest_service.py`): **Fixed** by replacing with explicit `RuntimeError` checks.
  - Remaining Low `B105` findings are false positives on `token_type` and `token_status == "active"` string comparisons.
- **`npm audit` (`docs/evidence/npm_audit.json`)**:
  - Reported 4 advisories in dev/frontend dependencies (`esbuild <=0.24.2`, `vite <=6.4.3`, `react-router 6.0.0–7.17.0` moderate/high). All are transitive/build-time or SSR hydration advisories (`vite` dev server / `react-router` SSR mode—HITD serves a static client-side SPA behind FastAPI/Nginx with no SSR hydration). Documented for routine major-version upgrades (`vite` v8 / `react-router-dom` v7).
- **`pip-audit` (`docs/evidence/clean_pip_audit.log`)**:
  - Executed inside clean install venv against `backend[dev]` dependencies: **No known vulnerabilities found** (editable local package `hitd-backend 0.1.0` skipped as local-only).

## 3. Privacy & Retention Notes
- **Pseudonymization**: When `HITD_PSEUDONYMIZE=true`, `identity` strings are keyed-HMAC hashed (`pseudo-<16hex>`) before database persistence (`app/core/security.py`).
- **Retention**: `POST /api/v1/settings/retention-run` deletes `events` older than `retention_days` (default 90) and appends a permanent audit entry.
- **No Secrets in Artifacts**: Decoy generators discard ephemeral JWT decoy keys and verify internal secrets never appear in generated token payloads.
