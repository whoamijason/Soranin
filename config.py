"""
config.py
Compatibility configuration shim for Soranin v2.0.
Add optional proxies to PROXIES_LIST here or via SORANIN_PROXIES in .env.
All secrets and runtime settings are managed by soranin.infrastructure.config.Settings.
"""

from __future__ import annotations

from soranin.infrastructure.config.settings import DEFAULT_USER_AGENTS, Settings

# Optional proxy list in format: protocol://user:password@host:port
# Examples:
#   "http://proxy1.example.com:8080"
#   "socks5://user:pass@proxy2.example.com:1080"
PROXIES_LIST: list[str] = []

USER_AGENTS: list[str] = list(DEFAULT_USER_AGENTS)
RESULTS_FOLDER = "Results"
USE_PROXIES = len(PROXIES_LIST) > 0


def load_settings() -> Settings:
    """Load typed Settings merging .env variables and local PROXIES_LIST."""
    return Settings.from_env(extra_proxies=tuple(PROXIES_LIST))


__all__ = ["PROXIES_LIST", "RESULTS_FOLDER", "USER_AGENTS", "USE_PROXIES", "load_settings"]
