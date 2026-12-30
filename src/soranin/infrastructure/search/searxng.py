"""SearXNG self-hosted search backend (zero API cost, supports advanced dorks)."""

from __future__ import annotations

import json
from urllib.parse import urljoin

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import HttpClientPort, SearchBatchResult, SearchHit, SettingsPort
from soranin.domain.rules import sanitize_text


class SearXNGSearchBackend:
    """Queries a self-hosted SearXNG JSON endpoint configured via SEARXNG_URL."""

    @property
    def backend_id(self) -> str:
        return "searxng"

    def is_available(self, settings: SettingsPort) -> bool:
        url = settings.get_secret("SEARXNG_URL")
        return bool(url and url.startswith(("http://", "https://")))

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        base_url = settings.get_secret("SEARXNG_URL")
        if not base_url:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
            )

        endpoint = urljoin(base_url.rstrip("/") + "/", "search")
        response = await http_client.request(
            "GET",
            endpoint,
            params={"q": query, "format": "json", "language": "en"},
            headers={"Accept": "application/json"},
            timeout_seconds=15.0,
            use_cache=use_cache,
            cache_key=f"searxng:{query}:{max_results}",
        )
        if response.status in {429, 202}:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.RATE_LIMITED,
                error=f"SearXNG rate limited (HTTP {response.status})",
            )
        if not response.ok:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.ERROR,
                error=response.error or f"HTTP {response.status}",
            )

        try:
            payload = json.loads(response.text)
        except json.JSONDecodeError as exc:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.ERROR,
                error=f"Invalid SearXNG JSON: {exc}",
            )

        raw_results = payload.get("results", []) if isinstance(payload, dict) else []
        hits: list[SearchHit] = []
        for item in raw_results[:max_results]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url:
                continue
            hits.append(
                SearchHit(
                    title=sanitize_text(str(item.get("title") or "Untitled"), 180),
                    url=url,
                    snippet=sanitize_text(str(item.get("content") or ""), 240),
                    backend=self.backend_id,
                    query=query,
                )
            )
        status = ProviderStatus.FOUND if hits else ProviderStatus.NOT_FOUND
        return SearchBatchResult(hits=tuple(hits), backend_used=self.backend_id, status=status)


__all__ = ["SearXNGSearchBackend"]
