"""Optional Serper.dev Google SERP backend (freemium introductory credits)."""

from __future__ import annotations

import json

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import HttpClientPort, SearchBatchResult, SearchHit, SettingsPort
from soranin.domain.rules import sanitize_text


class SerperSearchBackend:
    """Queries https://google.serper.dev/search when SERPER_API_KEY is configured."""

    ENDPOINT = "https://google.serper.dev/search"

    @property
    def backend_id(self) -> str:
        return "serper"

    def is_available(self, settings: SettingsPort) -> bool:
        return bool(settings.get_secret("SERPER_API_KEY"))

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        api_key = settings.get_secret("SERPER_API_KEY")
        if not api_key:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
            )

        response = await http_client.request(
            "POST",
            self.ENDPOINT,
            headers={
                "X-API-KEY": api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json_body={"q": query, "num": max_results},
            timeout_seconds=15.0,
            use_cache=use_cache,
            contains_secrets=True,
        )
        if response.status == 429:
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.RATE_LIMITED,
                error="Serper rate limit or quota exceeded (429)",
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
                error=f"Invalid Serper JSON: {exc}",
            )

        organic = payload.get("organic", []) if isinstance(payload, dict) else []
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


__all__ = ["SerperSearchBackend"]
