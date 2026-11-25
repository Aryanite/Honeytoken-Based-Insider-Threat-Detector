# Architectural & Dependency Decisions (HITD)

Every added dependency, infrastructure choice, and scope decision is logged here with a concise justification (Rule 8).

| Date | Decision | Choice | Justification |
|---|---|---|---|
| 2026-11-26 | Primary platform target | Linux (Docker/native) primary; Windows dev/test supported | `watchdog` / `inotify` provides rich FS events on Linux; Windows `ReadDirectoryChangesW` supports create/modify/move/delete (read not guaranteed). |
| 2026-11-26 | Web framework & validation | FastAPI + Pydantic v2 + Uvicorn | Async-native HTTP/SSE API with automatic OpenAPI docs and strict schema validation. |
| 2026-11-26 | Database & migrations | SQLite (WAL mode) + SQLAlchemy 2 + Alembic | Single-process durability and zero external DB overhead; WAL allows concurrent reads during ingestion. |
| 2026-11-26 | Async ingestion queue | In-process `asyncio.Queue` | Satisfies single-process constraint without Redis/Celery/Kafka operational complexity. |
| 2026-11-26 | Live UI transport | Server-Sent Events (SSE) + 3s polling fallback | Simpler than WebSockets for unidirectional server-to-dashboard event streaming. |
| 2026-11-26 | File monitoring | `watchdog` (event-driven, no polling loop) | Cross-platform event-driven FS monitoring; avoids polling overhead. |
| 2026-11-26 | Password hashing & tokens | `pwdlib[argon2]` (or `argon2-cffi`) + `PyJWT` | Modern Argon2id password hashing and lightweight standards-compliant JWT without abandoned `passlib`/`python-jose`. |
| 2026-11-26 | Configuration & rules | `PyYAML` (`yaml.safe_load`) | Declarative, auditable detection rules (`configs/detection_rules.yaml`) and scoring weights (`configs/scoring.yaml`). |
| 2026-11-26 | Frontend stack | React + TypeScript + Vite + Tailwind CSS + Recharts | Fast build, strict typing, accessible UI components, and clean time-series/bar visualizations. |
| 2026-11-26 | Evaluation & plotting | `numpy`, `scipy`, `matplotlib` | Reproducible ablation metrics, Wilcoxon signed-rank test, and publication-quality PDF/PNG figures. |
| 2026-11-26 | Testing & security tooling | `pytest`, `httpx`, `ruff`, `bandit`, `pip-audit` | Automated unit/integration/E2E/security tests plus static analysis and CVE auditing. |
| 2026-11-26 | Paper compilation | `main.tex` (`IEEEtran`) + `references.bib` + fallback PDF build | `pdflatex` is not installed on host; maintain full IEEE LaTeX source plus HTML/CSS IEEE-style headless Edge/Chrome PDF export (or pandoc/weasyprint if added) as documented in §10. |
