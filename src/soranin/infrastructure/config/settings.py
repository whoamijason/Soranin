"""Typed settings loaded from environment variables and optional proxy config."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

DEFAULT_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks4", "socks5", "socks5h"})

KNOWN_ENV_KEYS: tuple[str, ...] = (
    "SEARXNG_URL",
    "SERPER_API_KEY",
    "SERPAPI_KEY",
    "GITHUB_TOKEN",
    "EMAILREP_API_KEY",
    "HIBP_API_KEY",
    "INTELX_API_KEY",
    "VERIPHONE_API_KEY",
    "NUMLOOKUP_API_KEY",
    "NUMVERIFY_KEY",
)


def _validate_proxy_url(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES or not parsed.hostname:
        return None
    return cleaned


def _parse_positive_int(raw: str | None, default: int, minimum: int = 1) -> int:
    if not raw:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def _parse_positive_float(raw: str | None, default: float, minimum: float = 1.0) -> float:
    if not raw:
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings satisfying SettingsPort."""

    results_dir: Path = Path("Results")
    cache_db_path: Path = Path(".soranin_cache/cache.db")
    cache_ttl_seconds: int = 86_400
    max_concurrency: int = 15
    provider_timeout_seconds: float = 25.0
    proxies: tuple[str, ...] = ()
    user_agents: tuple[str, ...] = DEFAULT_USER_AGENTS
    _secrets: dict[str, str] = field(default_factory=dict, repr=False)

    def get_secret(self, key: str) -> str | None:
        value = self._secrets.get(key)
        return value if value else None

    def configured_keys_summary(self) -> dict[str, bool]:
        """Return boolean availability per optional key without exposing values."""
        return {key: bool(self._secrets.get(key)) for key in KNOWN_ENV_KEYS}

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        load_dotenv_file: bool = True,
        extra_proxies: tuple[str, ...] = (),
    ) -> Settings:
        """Build Settings from .env and OS environment (or injected mapping for tests)."""
        if env is None:
            if load_dotenv_file:
                load_dotenv()
            source: Mapping[str, str] = os.environ
        else:
            source = env

        secrets: dict[str, str] = {}
        for key in KNOWN_ENV_KEYS:
            val = source.get(key, "").strip()
            if val:
                secrets[key] = val

        raw_proxies = [
            item.strip() for item in source.get("SORANIN_PROXIES", "").split(",") if item.strip()
        ]
        raw_proxies.extend(extra_proxies)

        valid_proxies: list[str] = []
        seen: set[str] = set()
        for proxy in raw_proxies:
            validated = _validate_proxy_url(proxy)
            if validated and validated not in seen:
                seen.add(validated)
                valid_proxies.append(validated)

        ttl_hours = _parse_positive_int(source.get("SORANIN_CACHE_TTL_HOURS"), default=24)
        max_concurrency = _parse_positive_int(source.get("SORANIN_CONCURRENCY"), default=15)
        provider_timeout = _parse_positive_float(
            source.get("SORANIN_PROVIDER_TIMEOUT"), default=25.0
        )
        results_dir = Path(source.get("SORANIN_RESULTS_DIR", "Results").strip() or "Results")
        cache_db = Path(
            source.get("SORANIN_CACHE_PATH", ".soranin_cache/cache.db").strip()
            or ".soranin_cache/cache.db"
        )

        return cls(
            results_dir=results_dir,
            cache_db_path=cache_db,
            cache_ttl_seconds=ttl_hours * 3600,
            max_concurrency=max_concurrency,
            provider_timeout_seconds=provider_timeout,
            proxies=tuple(valid_proxies),
            user_agents=DEFAULT_USER_AGENTS,
            _secrets=secrets,
        )


__all__ = ["DEFAULT_USER_AGENTS", "KNOWN_ENV_KEYS", "Settings"]
