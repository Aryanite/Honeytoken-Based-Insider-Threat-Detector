"""Token safety verification and sandbox path confinement."""

from __future__ import annotations

import re
from pathlib import Path

# Regexes for real credential patterns that MUST NEVER appear in generated tokens.
_FORBIDDEN_REAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA(?!HITDFAKE)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
]

_NON_RESERVED_HOST_RE = re.compile(
    r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
    re.IGNORECASE,
)

_ALLOWED_DOMAINS = (".invalid", ".example", ".example.com", ".local", "localhost", "127.0.0.1")


class TokenSafetyError(ValueError):
    """Raised when a generated token fails safety invariants."""


class PathConfinementError(ValueError):
    """Raised when a deployment target path escapes configured sandbox roots."""


def assert_token_content_safe(content: str, forbidden_secrets: list[str] | None = None) -> None:
    """Validate that generated token content has zero real-credential or live-domain patterns."""
    for label, pattern in _FORBIDDEN_REAL_PATTERNS:
        if pattern.search(content):
            raise TokenSafetyError(f"Token content matched forbidden pattern: {label}")

    for match in _NON_RESERVED_HOST_RE.finditer(content):
        host = match.group(1).lower()
        if not any(host == d or host.endswith(d) for d in _ALLOWED_DOMAINS):
            raise TokenSafetyError(f"Token content references non-reserved domain: {host}")

    for secret in forbidden_secrets or []:
        if secret and secret in content:
            raise TokenSafetyError("Token content leaked internal management secret")


def resolve_confined_sandbox_path(target_path: str, sandbox_roots: list[Path]) -> Path:
    """Resolve target_path and ensure it resides strictly inside one of sandbox_roots."""
    if not target_path or "\x00" in target_path:
        raise PathConfinementError("Empty or null-byte path rejected")

    raw_parts = Path(target_path).parts
    if ".." in raw_parts:
        raise PathConfinementError("Parent traversal '..' is forbidden in deployment path")

    if not sandbox_roots:
        raise PathConfinementError("No sandbox roots configured")

    candidate = Path(target_path)
    resolved_roots = [r.resolve() for r in sandbox_roots]

    if not candidate.is_absolute():
        candidate_path = resolved_roots[0] / candidate
    else:
        candidate_path = candidate

    resolved = candidate_path.resolve()
    for root in resolved_roots:
        try:
            resolved.relative_to(root)
            if resolved == root:
                raise PathConfinementError(
                    "Target path must name a file inside sandbox root, not the root itself"
                )
            return resolved
        except ValueError:
            continue

    raise PathConfinementError(f"Path '{target_path}' escapes configured sandbox roots")
