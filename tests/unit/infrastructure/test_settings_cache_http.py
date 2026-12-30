"""Unit tests for Settings, SQLiteCache, AioHttpClient resilience, and Trio bridge."""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import patch

import aiohttp

from soranin.infrastructure.cache.sqlite_cache import SQLiteCache
from soranin.infrastructure.config.settings import Settings
from soranin.infrastructure.http.client import AioHttpClient
from soranin.infrastructure.http.trio_bridge import build_httpx_clients, run_trio_isolated


class _StubAioResponse:
    def __init__(self, status: int, body: str, url: str) -> None:
        self.status = status
        self._body = body
        self.url = url
        self.headers = {"Content-Type": "application/json"}

    async def text(self, errors: str = "strict") -> str:
        del errors
        return self._body

    async def __aenter__(self) -> _StubAioResponse:
        return self

    async def __aexit__(self, *args: object) -> None:
        del args


class _StubAioSession:
    def __init__(self, outcomes: Sequence[_StubAioResponse | BaseException]) -> None:
        self._outcomes = list(outcomes)
        self.closed = False
        self.call_count = 0

    def request(self, *args: Any, **kwargs: Any) -> _StubAioResponse:
        del args, kwargs
        self.call_count += 1
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    async def close(self) -> None:
        self.closed = True


def test_settings_parses_env_and_filters_invalid_proxies(tmp_path: Path) -> None:
    settings = Settings.from_env(
        env={
            "HIBP_API_KEY": "my-secret",
            "SORANIN_PROXIES": "http://proxy1.local:8080, invalid://bad, socks5://u:p@proxy2.local:1080",
            "SORANIN_CACHE_TTL_HOURS": "12",
            "SORANIN_CONCURRENCY": "8",
            "SORANIN_PROVIDER_TIMEOUT": "15",
            "SORANIN_RESULTS_DIR": str(tmp_path / "out"),
        },
        load_dotenv_file=False,
        extra_proxies=("http://proxy1.local:8080", "https://proxy3.local:8443"),
    )
    assert settings.get_secret("HIBP_API_KEY") == "my-secret"
    assert settings.get_secret("SERPAPI_KEY") is None
    assert settings.cache_ttl_seconds == 12 * 3600
    assert settings.max_concurrency == 8
    assert settings.provider_timeout_seconds == 15.0
    assert settings.proxies == (
        "http://proxy1.local:8080",
        "socks5://u:p@proxy2.local:1080",
        "https://proxy3.local:8443",
    )
    summary = settings.configured_keys_summary()
    assert summary["HIBP_API_KEY"] is True
    assert summary["SERPAPI_KEY"] is False
    assert "my-secret" not in repr(settings)


def test_sqlite_cache_get_set_expiry_and_prune(tmp_path: Path) -> None:
    cache = SQLiteCache(tmp_path / "cache.db", default_ttl_seconds=60)
    assert cache.get("missing") is None

    cache.set("k1", {"status": 200, "text": "hello"})
    assert cache.get("k1") == {"status": 200, "text": "hello"}

    cache.set("short", {"status": 200}, ttl_seconds=1)
    time.sleep(1.05)
    assert cache.get("short") is None

    cache.set("short2", {"status": 200}, ttl_seconds=1)
    time.sleep(1.05)
    pruned = cache.prune_expired()
    assert pruned >= 1


async def test_aiohttp_client_caches_200_and_retries_transient_503(
    base_settings: Settings,
    tmp_path: Path,
) -> None:
    cache = SQLiteCache(tmp_path / "http.db", default_ttl_seconds=60)
    client = AioHttpClient(
        base_settings, cache=cache, max_retries=2, backoff_initial=0.01, backoff_max=0.02
    )
    stub = _StubAioSession(
        [
            _StubAioResponse(503, "busy", "https://example.org/data"),
            _StubAioResponse(200, '{"ok": true}', "https://example.org/data"),
        ]
    )

    try:
        with patch("aiohttp.ClientSession", return_value=stub):
            first = await client.request("GET", "https://example.org/data")
            assert first.status == 200
            assert first.from_cache is False
            assert '"ok": true' in first.text
            assert stub.call_count == 2

            # Second request comes directly from SQLiteCache without calling session.request
            second = await client.request("GET", "https://example.org/data")
            assert second.status == 200
            assert second.from_cache is True
            assert second.text == first.text
            assert stub.call_count == 2
    finally:
        await client.close()


async def test_aiohttp_client_blocks_plaintext_http_when_carrying_secrets(
    base_settings: Settings,
) -> None:
    client = AioHttpClient(base_settings, max_retries=0)
    try:
        resp = await client.request(
            "GET",
            "http://apilayer.net/api/validate?access_key=LEAKED",
            contains_secrets=True,
        )
        assert resp.status == 0
        assert resp.error is not None
        assert "HTTPS required" in resp.error
        assert "LEAKED" not in resp.url
    finally:
        await client.close()


async def test_aiohttp_client_returns_429_after_retry_exhaustion_and_handles_errors(
    base_settings: Settings,
) -> None:
    client = AioHttpClient(base_settings, max_retries=1, backoff_initial=0.01, backoff_max=0.02)
    stub = _StubAioSession(
        [
            _StubAioResponse(429, "slow down", "https://api.example.org/limited"),
            _StubAioResponse(429, "still limited", "https://api.example.org/limited"),
            TimeoutError(),
            TimeoutError(),
            aiohttp.ClientConnectionError("boom"),
            aiohttp.ClientConnectionError("boom"),
        ]
    )
    try:
        with patch("aiohttp.ClientSession", return_value=stub):
            resp = await client.request("GET", "https://api.example.org/limited", use_cache=False)
            assert resp.status == 429

            resp_to = await client.request(
                "GET", "https://api.example.org/timeout", use_cache=False
            )
            assert resp_to.status == 408

            resp_err = await client.request("GET", "https://api.example.org/fail", use_cache=False)
            assert resp_err.status == 0
            assert resp_err.error is not None
    finally:
        await client.close()


async def test_trio_bridge_clients_and_isolated_execution() -> None:
    clients = build_httpx_clients(("http://proxy1.local:8080", "not-a-valid-proxy"))
    assert len(clients) == 1
    for c in clients:
        await c.aclose()

    direct_clients = build_httpx_clients(())
    assert len(direct_clients) == 1
    for c in direct_clients:
        await c.aclose()

    async def _trio_fn() -> int:
        import trio

        await trio.lowlevel.checkpoint()
        return 42

    result = await run_trio_isolated(_trio_fn, thread_prefix="test-trio")
    assert result == 42
