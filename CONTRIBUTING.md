# Contributing to HITD

Thank you for contributing to the Honeytoken Insider Threat Detector (HITD).

## Scope & Safety Rules
- **Defensive research only**: Do not add live offensive tooling, external callbacks, or real credential material. All honeytokens must remain synthetic, locally confined, and pass the safety test (`tests/unit/test_m3_tokens_and_safety.py`).
- **Config-driven rules**: Rule thresholds and scoring weights live under `configs/*.yaml` (`configs/frozen_params.yaml` records the benchmark-frozen evaluation parameters).

## Development Setup
```bash
pip install -e "./backend[dev,eval]"
cd frontend && npm ci && cd ..
```

## Required Pre-PR Checks
```bash
pytest backend/tests -v
python -m ruff check backend
python -m bandit -r backend/app -x backend/tests -ll
python experiments/run_all.py --family all --tune --heldout --skip-perf
```
