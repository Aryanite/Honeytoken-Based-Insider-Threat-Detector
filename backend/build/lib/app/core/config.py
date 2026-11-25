"""Application configuration loaded from environment and YAML files."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict


def _find_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in [here, *here.parents]:
        if (parent / "configs").is_dir():
            return parent
    return Path.cwd()


REPO_ROOT = _find_repo_root()


class Settings(BaseSettings):
    """Runtime settings for HITD."""

    model_config = SettingsConfigDict(
        env_prefix="HITD_",
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    db_url: str = f"sqlite+aiosqlite:///{(REPO_ROOT / 'hitd.db').as_posix()}"
    jwt_secret: str = "DEV_ONLY_INSECURE_SECRET_CHANGE_IN_PRODUCTION_32B"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    pseudonymize_key: str = "DEV_ONLY_PSEUDONYMIZE_KEY_CHANGE_IN_PROD"
    pseudonymize: bool = False
    sandbox_roots: str = str((REPO_ROOT / "sandbox").resolve())
    default_admin_user: str = "admin"
    default_admin_password: str = "ChangeMeNow123!"
    webhook_url: str = ""
    web_decoy_host: str = "127.0.0.1"
    web_decoy_port: int = 8000
    retention_days: int = 90
    max_event_bytes: int = 16384
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    config_dir: str = str(REPO_ROOT / "configs")

    @property
    def sandbox_root_paths(self) -> list[Path]:
        """Return resolved Path objects for configured sandbox roots."""
        roots: list[Path] = []
        for raw in self.sandbox_roots.split(","):
            raw = raw.strip()
            if not raw:
                continue
            p = Path(raw)
            if not p.is_absolute():
                p = (REPO_ROOT / p).resolve()
            else:
                p = p.resolve()
            roots.append(p)
        return roots

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


_YAML_CACHE: dict[tuple[str, int], dict[str, Any]] = {}


def load_yaml_config(filename: str, config_dir: Path | None = None) -> dict[str, Any]:
    base = config_dir or Path(get_settings().config_dir)
    path = base / filename
    if not path.exists():
        return {}
    mtime = path.stat().st_mtime_ns
    key = (str(path), mtime)
    cached = _YAML_CACHE.get(key)
    if cached is not None:
        return cached
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    parsed = data if isinstance(data, dict) else {}
    _YAML_CACHE[key] = parsed
    return parsed
