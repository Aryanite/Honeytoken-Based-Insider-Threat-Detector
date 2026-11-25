# HITD Security & Quality Assessment

## 1. Automated Test Suite (`docs/evidence/a8_full_pytest.log`)
All **24** unit, integration, and security tests pass (`24 passed in 16.88s`):
- **Token Safety & Path Traversal (`tests/unit/test_m3_tokens_and_safety.py`)**: 4,000 generated tokens (1,000 per type) passed zero-violation regex, reserved-domain allowlist (`.invalid`/`.example`), and internal-secret exclusion checks; path traversal (`..`, null bytes, outside paths, symlink escapes) rejected with `400`.
- **Auth, RBAC & Audit Chain (`tests/unit/test_m4_security.py`, `tests/integration/test_m4_rbac_audit_retention.py`)**: Argon2id password hashing, JWT tampering/expiration (`401`), collector HMAC-SHA256 + ±300s replay rejection, 3-role RBAC (`admin`, `analyst`, `viewer`) enforced (`403`), and SHA-256 `audit_log` chain tamper detection verified.
- **Sync/Async Ingestion Parity & Correlation (`tests/integration/test_m2_correlation_scoring.py`)**: Verified `ingest_event_sync` and `ingest_event` write matching risk scores, rule hits, and deduped alerts.
- **Injection, Payload & Rate-Limit Hardening (`tests/security/test_m7_security.py`)**: SQL injection payloads parameterized cleanly; malformed schemas rejected (`422`); oversized events rejected (`413`); newline/control-character log injection stripped; web decoy rate limit enforced (`429`).

## 2. Static Analysis (`ruff`, `bandit`)
### Ruff (`docs/evidence/a8_ruff.log`)
- **Fixed in Phase A8**:
  - `I001` unsorted imports in `backend/app/main.py` — **Fixed**.
  - `B101` `assert ts is not None` in `backend/app/pipeline/detect.py` — **Fixed** (replaced with explicit `ValueError`).
  - `E501` long lines in `backend/app/pipeline/score.py`, `tests/integration/test_m1_vertical_slice.py`, `tests/integration/test_m2_correlation_scoring.py`, and `tests/security/test_m7_security.py` — **Fixed**.
  - `F401` unused import (`Path`) in `tests/unit/test_detection_and_scoring.py` & `F841` unused variable (`res3`) in `tests/integration/test_m2_correlation_scoring.py` — **Fixed**.
  - `UP012` unnecessary `.encode("utf-8")` in `backend/app/tokens/generators.py` and `tests/integration/test_m4_rbac_audit_retention.py` — **Fixed**.
- **Documented Remaining Findings (56 heuristic warnings across `backend/`, 0 style/bug/import/type warnings)**:
  - `B008` (`Depends()` defaults in `backend/pyproject.toml`): Standard FastAPI dependency-injection pattern (`ignore = ["S101", "B008"]`).
  - `S105` (39 findings across `backend/app` and `tests/`): Low/Medium-confidence heuristic false positives on non-secret enum/status/ID literals (`token_type == "file_decoy"`, `token_status != "active"`, `token_id="sync-tok-1"`), development-only fallback strings in `backend/app/core/config.py` (must be overridden in `.env` for non-local use), and synthetic HMAC test fixtures. Rationale: renaming domain columns solely to appease regex rules reduces readability; mitigated by mandatory non-default env overrides in deployment docs and `tests/security/`.
  - `S106` (16 findings) & `S107` (1 finding): False positives flagged on `token_id="t1"` test/sync fixture arguments (`tests/unit/test_detection_and_scoring.py`, `tests/integration/test_m2_correlation_scoring.py`). Severity: Informational; zero production risk.

### Bandit (`docs/evidence/a8_bandit.log`)
- Scanned **3,791 LOC** (`bandit -r backend/app -x backend/tests -ll`): **0 High**, **0 Medium**, **0 skipped lines**.
- `16` Low-severity `B105` findings correspond identically to the non-secret `"active"` / `"db_decoy"` enum comparisons and `config.py` dev defaults documented above.

## 3. Dependency Audits (`pip-audit`, `npm audit`)
### Python Dependencies (`docs/evidence/a8_pip_audit.log`)
- Initial audit on a fresh `python -m venv` flagged Python 3.12's bundled `pip 25.0.1` (`12` advisories fixed in `pip >= 26.2`).
- Re-tested cleanly after upgrading `pip` inside the clean venv (`python -m pip install --upgrade pip`): **`No known vulnerabilities found`** (`exit 0`; local package `hitd-backend 0.1.0` skipped as non-PyPI). All 80 resolved packages are pinned in `requirements.lock`.

### Frontend NPM Dependencies (`docs/evidence/a8_npm_audit.json`)
`npm audit` reported **4 advisories** (`0 critical`, `1 high`, `3 moderate`):
1. **`vite` (High) & `esbuild` (Moderate)** — `devDependencies` only (`esbuild <=0.24.2`, `vite <=6.4.3`; requires SemVer major jump to `vite@8.3.8`):
   - Advisories affect the local `vite` dev server (`server.fs.allow`/`launch-editor` UNC handling / cross-origin dev middleware).
   - **Risk & Rationale**: Production HITD serves static bundled assets (`npm run build` -> `frontend/dist`) and does **not** run Vite or `esbuild` at runtime. Developers must bind `vite` dev server to `127.0.0.1` only. Deferred major bump (`vite 5 -> 8`) to avoid breaking Tailwind/React build tooling during stabilization.
2. **`react-router` / `react-router-dom` `^6.28.0` (Moderate)** — requires SemVer major upgrade to `react-router-dom@7.18.7`:
   - `deserializeErrors()` constructor injection applies **only** to React Router SSR hydration (`HITD` is a pure client-side SPA with zero SSR).
   - Backslash open-redirect risk via `<Link>` / `useNavigate` applies only when passing untrusted external redirect targets; HITD navigates exclusively to hardcoded static client routes (`/`, `/honeytokens`, `/events`, `/incidents`, `/admin`). Accepted for MVP and scheduled for v1.1 upgrade to React Router v7.

## 4. Privacy & Retention Controls
- **Pseudonymization**: When `HITD_PSEUDONYMIZE=true`, `identity` strings are keyed-HMAC hashed (`pseudo-<16hex>`) before DB persistence (`app/core/security.py`).
- **Retention**: `POST /api/v1/settings/retention-run` deletes `events` older than `retention_days` (default 90) and records a tamper-evident audit entry.
- **No Functional Secrets**: Synthetic generators (`backend/app/tokens/generators.py`) discard ephemeral keys and pass 4,000-token non-functionality checks.
