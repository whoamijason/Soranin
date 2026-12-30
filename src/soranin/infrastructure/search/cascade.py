"""Cascading search backend (SearXNG -> ddgs -> Serper -> SerpApi)."""

from __future__ import annotations

from collections.abc import Sequence

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import (
    HttpClientPort,
    SearchBackendPort,
    SearchBatchResult,
    SettingsPort,
)
from soranin.infrastructure.search.ddgs_backend import DdgsSearchBackend
from soranin.infrastructure.search.searxng import SearXNGSearchBackend
from soranin.infrastructure.search.serpapi import SerpApiSearchBackend
from soranin.infrastructure.search.serper import SerperSearchBackend


class CascadeSearchBackend:
    """Tries configured search backends in priority order with automatic fallback."""

    def __init__(self, backends: Sequence[SearchBackendPort] | None = None) -> None:
        self._backends: tuple[SearchBackendPort, ...] = tuple(
            backends
            if backends is not None
            else (
                SearXNGSearchBackend(),
                DdgsSearchBackend(),
                SerperSearchBackend(),
                SerpApiSearchBackend(),
            )
        )

    @property
    def backend_id(self) -> str:
        return "cascade"

    def is_available(self, settings: SettingsPort) -> bool:
        return any(backend.is_available(settings) for backend in self._backends)

    def available_backends(self, settings: SettingsPort) -> tuple[str, ...]:
        return tuple(
            backend.backend_id for backend in self._backends if backend.is_available(settings)
        )

    def supports_advanced_operators(self, settings: SettingsPort) -> bool:
        """Return True when an advanced SERP backend (SearXNG/Serper/SerpApi) is available."""
        return any(
            backend.backend_id != "ddgs" and backend.is_available(settings)
            for backend in self._backends
        )

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        last_failure: SearchBatchResult | None = None

        for backend in self._backends:
            if not backend.is_available(settings):
                continue
            result = await backend.search(
                query,
                max_results=max_results,
                http_client=http_client,
                settings=settings,
                use_cache=use_cache,
            )
            if result.status in {ProviderStatus.FOUND, ProviderStatus.NOT_FOUND}:
                return result
            last_failure = result

        if last_failure is not None:
            return last_failure
        return SearchBatchResult(
            backend_used=self.backend_id,
            status=ProviderStatus.SKIPPED_NO_CONFIG,
            error="No search backend available",
        )


__all__ = ["CascadeSearchBackend"]
