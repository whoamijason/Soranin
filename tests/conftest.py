"""Shared pytest fixtures and in-memory test doubles for Soranin."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import (
    ExecutionContext,
    HttpResponse,
    SearchBatchResult,
    SearchHit,
    SettingsPort,
)
from soranin.domain.targets import EmailTarget, PhoneTarget
from soranin.infrastructure.config.settings import Settings


class FakeHttpClient:
    """In-memory deterministic HttpClientPort test double."""

    def __init__(
        self,
        handler: Callable[[str, str, dict[str, Any]], HttpResponse] | None = None,
    ) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: dict[str, Any] | None = None,
        timeout_seconds: float = 12.0,
        use_cache: bool = True,
        cache_key: str | None = None,
        allow_redirects: bool = True,
        contains_secrets: bool = False,
    ) -> HttpResponse:
        call = {
            "method": method,
            "url": url,
            "headers": headers or {},
            "params": params or {},
            "data": data,
            "json_body": json_body,
            "timeout_seconds": timeout_seconds,
            "use_cache": use_cache,
            "cache_key": cache_key,
            "allow_redirects": allow_redirects,
            "contains_secrets": contains_secrets,
        }
        self.calls.append(call)
        if self._handler is None:
            return HttpResponse(status=404, url=url)
        return self._handler(method, url, call)

    async def close(self) -> None:
        return None


class FakeSearchBackend:
    """In-memory deterministic SearchBackendPort test double."""

    def __init__(
        self,
        hits: tuple[SearchHit, ...] = (),
        status: ProviderStatus = ProviderStatus.FOUND,
        backend_id: str = "fake_search",
        error: str | None = None,
        available: bool = True,
    ) -> None:
        self._hits = hits
        self._status = status
        self._backend_id = backend_id
        self._error = error
        self._available = available
        self.queries: list[str] = []

    @property
    def backend_id(self) -> str:
        return self._backend_id

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return self._available

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: Any,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        del max_results, http_client, settings, use_cache
        self.queries.append(query)
        return SearchBatchResult(
            hits=self._hits,
            backend_used=self._backend_id,
            status=self._status,
            error=self._error,
        )


@pytest.fixture
def base_settings(tmp_path: Path) -> Settings:
    return Settings.from_env(
        env={
            "SORANIN_RESULTS_DIR": str(tmp_path / "Results"),
            "SORANIN_CACHE_PATH": str(tmp_path / "cache.db"),
            "SORANIN_CACHE_TTL_HOURS": "1",
            "SORANIN_CONCURRENCY": "5",
            "SORANIN_PROVIDER_TIMEOUT": "5",
        },
        load_dotenv_file=False,
    )


@pytest.fixture
def rich_settings(tmp_path: Path) -> Settings:
    return Settings.from_env(
        env={
            "SORANIN_RESULTS_DIR": str(tmp_path / "Results"),
            "SORANIN_CACHE_PATH": str(tmp_path / "cache.db"),
            "SEARXNG_URL": "http://127.0.0.1:8080",
            "SERPER_API_KEY": "serper-secret",
            "SERPAPI_KEY": "serpapi-secret",
            "GITHUB_TOKEN": "test-github-token",
            "EMAILREP_API_KEY": "emailrep-secret",
            "HIBP_API_KEY": "hibp-secret",
            "INTELX_API_KEY": "intelx-secret",
            "VERIPHONE_API_KEY": "veriphone-secret",
            "NUMLOOKUP_API_KEY": "numlookup-secret",
            "NUMVERIFY_KEY": "numverify-secret",
            "SORANIN_PROXIES": "http://user:pass@proxy1.local:8080,socks5://proxy2.local:1080",
        },
        load_dotenv_file=False,
    )


@pytest.fixture
def sample_gmail() -> EmailTarget:
    return EmailTarget.from_raw("j.doe+work@googlemail.com")


@pytest.fixture
def sample_phone() -> PhoneTarget:
    return PhoneTarget.from_raw("+34666777888").with_parsed_metadata(
        country_iso="ES",
        calling_code="34",
        national_number="666777888",
        formatted_international="+34 666 77 78 88",
        formatted_national="666 77 78 88",
        region_description="Spain",
        original_carrier="Movistar",
        line_type="MOBILE",
        timezones=("Europe/Madrid",),
        is_valid_number=True,
        is_possible_number=True,
    )


def make_context(
    settings: Settings,
    http_client: FakeHttpClient | None = None,
    search_backend: FakeSearchBackend | None = None,
    pivot_usernames: tuple[str, ...] = (),
) -> ExecutionContext:
    return ExecutionContext(
        http_client=http_client or FakeHttpClient(),
        settings=settings,
        search_backend=search_backend,
        use_cache=False,
        pivot_usernames=pivot_usernames,
    )
