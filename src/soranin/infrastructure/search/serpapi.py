"""Optional SerpApi Google SERP backend with proper URL encoding."""

from __future__ import annotations

import json

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import HttpClientPort, SearchBatchResult, SearchHit, SettingsPort
from soranin.domain.rules import sanitize_text


class SerpApiSearchBackend:
    """Queries https://serpapi.com/search.json via safe params encoding."""

    ENDPOINT = "https://serpapi.com/search.json"

    @property
    def backend_id(self) -> str:
        return "serpapi"

    def is_available(self, settings: SettingsPort) -> bool:
        return bool(settings.get_secret("SERPAPI_KEY"))

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        api_key = settings.get_secret("SERPAPI_KEY")
        if not api_key:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
            )

        response = await http_client.request(
            "GET",
            self.ENDPOINT,
            params={
                "q": query,
                "api_key": api_key,
                "engine": "google",
                "num": max_results,
                "hl": "en",
            },
            headers={"Accept": "application/json"},
            timeout_seconds=15.0,
            use_cache=use_cache,
            cache_key=f"serpapi:{query}:{max_results}",
            contains_secrets=True,
        )
        if response.status == 429:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.RATE_LIMITED,
                error="SerpApi rate limit reached (429)",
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
                error=f"Invalid SerpApi JSON: {exc}",
            )

        if isinstance(payload, dict) and "error" in payload:
            err_msg = str(payload["error"])
            if "hasn't returned any results" in err_msg.lower():
                return SearchBatchResult(
                    backend_used=self.backend_id,
                    status=ProviderStatus.NOT_FOUND,
                )
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.ERROR,
                error=err_msg,
            )

        organic = payload.get("organic_results", []) if isinstance(payload, dict) else []
        hits = [
            SearchHit(
                title=sanitize_text(str(item.get("title") or "Untitled"), 180),
                url=str(item.get("link") or "").strip(),
                snippet=sanitize_text(str(item.get("snippet") or ""), 240),
                backend=self.backend_id,
                query=query,
            )
            for item in organic[:max_results]
            if isinstance(item, dict) and item.get("link")
        ]
        status = ProviderStatus.FOUND if hits else ProviderStatus.NOT_FOUND
        return SearchBatchResult(hits=tuple(hits), backend_used=self.backend_id, status=status)


__all__ = ["SerpApiSearchBackend"]
