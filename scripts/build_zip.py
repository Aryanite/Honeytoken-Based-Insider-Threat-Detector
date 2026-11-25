"""Build final distribution archive dist/HITD_Final.zip excluding secrets, venvs, caches, DBs, and node_modules."""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = ROOT / "dist"
OUT_ZIP = DIST_DIR / "HITD_Final.zip"

EXCLUDE_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "sandbox",
}

EXCLUDE_FILES = {".env", ".env.local", "Thumbs.db", ".DS_Store"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".pyd", ".db", ".db-shm", ".db-wal", ".sqlite", ".sqlite3", ".log"}


def should_include(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    for part in rel.parts[:-1]:
        if part in EXCLUDE_DIRS or part.endswith(".egg-info"):
            return False
    if path.name in EXCLUDE_DIRS or path.name in EXCLUDE_FILES:
        return False
    if path.suffix.lower() in EXCLUDE_SUFFIXES:
        # Keep evidence logs under docs/evidence/ and results/logs/
        if "evidence" in rel.parts or ("results" in rel.parts and "logs" in rel.parts):
            return True
        return False
    if "frontend" in rel.parts and "dist" in rel.parts:
        return False
    return True


def main() -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(ROOT.rglob("*")):
            if item.is_file() and should_include(item):
                zf.write(item, arcname=str(item.relative_to(ROOT)))
                count += 1
    print(f"Created {OUT_ZIP} with {count} files ({OUT_ZIP.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
