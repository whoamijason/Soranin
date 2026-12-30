"""Zero-key metasearch fallback backed by the ddgs Python library."""

from __future__ import annotations

import asyncio
from typing import Any

from soranin.domain.enums import ProviderStatus
from soranin.domain.ports import HttpClientPort, SearchBatchResult, SearchHit, SettingsPort
from soranin.domain.rules import redact_secrets, sanitize_text


class DdgsSearchBackend:
    """Zero-key web search adapter using ddgs with conservative error/rate-limit handling."""

    @property
    def backend_id(self) -> str:
        return "ddgs"

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        try:
            import ddgs  # noqa: F401
        except ImportError:
            return False
        return True

    @staticmethod
    def _run_sync_query(query: str, max_results: int, proxy: str | None) -> list[dict[str, Any]]:
        from ddgs import DDGS

        kwargs: dict[str, Any] = {"timeout": 12}
        if proxy:
            kwargs["proxy"] = proxy
        with DDGS(**kwargs) as client:
            raw = client.text(query, max_results=max_results)
        return list(raw) if raw else []

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult:
        del http_client, use_cache
        proxy = settings.proxies[0] if settings.proxies else None
        try:
            raw_results = await asyncio.to_thread(self._run_sync_query, query, max_results, proxy)
        except Exception as exc:
            msg = redact_secrets(str(exc))
            lowered = msg.lower()
            if "no results" in lowered:
                return SearchBatchResult(
                    backend_used=self.backend_id,
                    status=ProviderStatus.NOT_FOUND,
                )
            if "ratelimit" in lowered or "202" in lowered or "429" in lowered:
                return SearchBatchResult(
                    backend_used=self.backend_id,
                    status=ProviderStatus.RATE_LIMITED,
                    error=f"ddgs rate limited: {msg}",
                )
            return SearchBatchResult(
                backend_used=self.backend_id,
                status=ProviderStatus.ERROR,
                error=msg,
            )

        hits: list[SearchHit] = []
        for item in raw_results[:max_results]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("href") or item.get("url") or "").strip()
            if not url:
                continue
            hits.append(
                SearchHit(
                    title=sanitize_text(str(item.get("title") or "Untitled"), 180),
                    url=url,
                    snippet=sanitize_text(str(item.get("body") or item.get("snippet") or ""), 240),
                    backend=self.backend_id,
                    query=query,
                )
            )
        status = ProviderStatus.FOUND if hits else ProviderStatus.NOT_FOUND
        return SearchBatchResult(hits=tuple(hits), backend_used=self.backend_id, status=status)


__all__ = ["DdgsSearchBackend"]
