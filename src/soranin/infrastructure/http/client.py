"""Resilient async HTTP client with retries, proxy rotation, TLS guard, and TTL cache."""

from __future__ import annotations

import asyncio
import itertools
import logging
import random
from typing import Any
from urllib.parse import urlencode, urlparse

import aiohttp
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential_jitter,
)

from soranin.domain.ports import CachePort, HttpResponse, SettingsPort
from soranin.domain.rules import redact_secrets

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
CACHEABLE_STATUS_CODES = frozenset({200, 404})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class _TransientStatusError(Exception):
    """Internal signal used by tenacity to retry transient HTTP status codes."""

    def __init__(self, response: HttpResponse) -> None:
        super().__init__(f"Transient HTTP status {response.status}")
        self.response = response


class AioHttpClient:
    """Shared async HTTP adapter implementing HttpClientPort."""

    def __init__(
        self,
        settings: SettingsPort,
        *,
        cache: CachePort | None = None,
        max_retries: int = 2,
        backoff_initial: float = 0.5,
        backoff_max: float = 6.0,
    ) -> None:
        self._settings = settings
        self._cache = cache
        self._max_retries = max(0, max_retries)
        self._backoff_initial = backoff_initial
        self._backoff_max = backoff_max
        self._session: aiohttp.ClientSession | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._proxy_cycle = itertools.cycle(settings.proxies) if settings.proxies else None

    async def _ensure_session(self) -> tuple[aiohttp.ClientSession, asyncio.Semaphore]:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self._settings.max_concurrency)
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=self._settings.max_concurrency,
                limit_per_host=5,
                ssl=True,
            )
            timeout = aiohttp.ClientTimeout(total=self._settings.provider_timeout_seconds)
            self._session = aiohttp.ClientSession(connector=connector, timeout=timeout)
        return self._session, self._semaphore

    def _next_proxy(self) -> str | None:
        if self._proxy_cycle is None:
            return None
        return next(self._proxy_cycle)

    def _random_user_agent(self) -> str:
        agents = self._settings.user_agents
        if not agents:
            return "Soranin/2.0"
        return random.choice(agents)  # noqa: S311

    @staticmethod
    def _is_plaintext_secret_violation(url: str, contains_secrets: bool) -> bool:
        if not contains_secrets:
            return False
        parsed = urlparse(url)
        if parsed.scheme.lower() != "http":
            return False
        host = (parsed.hostname or "").lower()
        return host not in LOCAL_HOSTS

    @staticmethod
    def _build_cache_key(
        method: str,
        url: str,
        params: dict[str, Any] | None,
        explicit_key: str | None,
    ) -> str:
        if explicit_key:
            return explicit_key
        query = urlencode(sorted((params or {}).items()), doseq=True)
        return f"{method.upper()}:{url}?{query}"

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
        if self._is_plaintext_secret_violation(url, contains_secrets):
            return HttpResponse(
                status=0,
                url=redact_secrets(url),
                error="Refused to transmit credentials over plaintext HTTP (HTTPS required)",
            )

        method_upper = method.upper()
        can_cache = (
            use_cache
            and self._cache is not None
            and method_upper == "GET"
            and (not contains_secrets or cache_key is not None)
        )
        resolved_cache_key = (
            self._build_cache_key(method_upper, url, params, cache_key) if can_cache else ""
        )

        if can_cache and self._cache is not None:
            cached = self._cache.get(resolved_cache_key)
            if cached is not None:
                return HttpResponse(
                    status=int(cached.get("status", 200)),
                    text=str(cached.get("text", "")),
                    headers=dict(cached.get("headers", {})),
                    url=str(cached.get("url", redact_secrets(url))),
                    from_cache=True,
                )

        req_headers = dict(headers or {})
        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers["User-Agent"] = self._random_user_agent()

        session, semaphore = await self._ensure_session()
        last_response: HttpResponse | None = None

        async def _single_attempt() -> HttpResponse:
            proxy = self._next_proxy()
            req_timeout = aiohttp.ClientTimeout(total=timeout_seconds)
            async with (
                semaphore,
                session.request(
                    method_upper,
                    url,
                    headers=req_headers,
                    params=params,
                    data=data,
                    json=json_body,
                    proxy=proxy,
                    timeout=req_timeout,
                    allow_redirects=allow_redirects,
                ) as resp,
            ):
                body = await resp.text(errors="ignore")
                http_resp = HttpResponse(
                    status=resp.status,
                    text=body,
                    headers=dict(resp.headers),
                    url=redact_secrets(str(resp.url)),
                )
                if resp.status in RETRYABLE_STATUS_CODES:
                    raise _TransientStatusError(http_resp)
                return http_resp

        try:
            async for attempt in AsyncRetrying(
                retry=retry_if_exception_type(
                    (_TransientStatusError, aiohttp.ClientError, TimeoutError)
                ),
                stop=stop_after_attempt(self._max_retries + 1),
                wait=wait_exponential_jitter(
                    multiplier=self._backoff_initial,
                    max=self._backoff_max,
                ),
                reraise=True,
            ):
                with attempt:
                    last_response = await _single_attempt()
        except _TransientStatusError as exc:
            last_response = exc.response
        except TimeoutError:
            logger.debug("HTTP timeout on %s", redact_secrets(url))
            return HttpResponse(status=408, url=redact_secrets(url), error="Request timed out")
        except aiohttp.ClientError as exc:
            safe_err = redact_secrets(str(exc))
            logger.debug("HTTP client error on %s: %s", redact_secrets(url), safe_err)
            return HttpResponse(status=0, url=redact_secrets(url), error=safe_err)
        except Exception as exc:  # pragma: no cover - defensive fallback
            safe_err = redact_secrets(str(exc))
            logger.warning("Unexpected HTTP error on %s: %s", redact_secrets(url), safe_err)
            return HttpResponse(status=0, url=redact_secrets(url), error=safe_err)

        assert last_response is not None
        if can_cache and self._cache is not None and last_response.status in CACHEABLE_STATUS_CODES:
            self._cache.set(
                resolved_cache_key,
                {
                    "status": last_response.status,
                    "text": last_response.text,
                    "headers": last_response.headers,
                    "url": last_response.url,
                },
            )
        return last_response

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None


__all__ = ["CACHEABLE_STATUS_CODES", "RETRYABLE_STATUS_CODES", "AioHttpClient"]
