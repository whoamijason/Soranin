"""Thread-isolated Trio bridge for third-party libraries (Holehe, Ignorant)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TypeVar

import httpx
import trio

from soranin.domain.rules import redact_secrets

logger = logging.getLogger(__name__)
T = TypeVar("T")


def build_httpx_clients(
    proxies: tuple[str, ...],
    *,
    timeout: float = 15.0,
) -> list[httpx.AsyncClient]:
    """Create httpx AsyncClient instances configured with optional proxy rotation."""
    clients: list[httpx.AsyncClient] = []
    for proxy_url in proxies:
        try:
            clients.append(
                httpx.AsyncClient(timeout=timeout, proxy=proxy_url, follow_redirects=True)
            )
        except Exception as exc:
            logger.warning(
                "Skipping invalid proxy for httpx client (%s): %s",
                redact_secrets(proxy_url),
                redact_secrets(str(exc)),
            )
    if not clients:
        clients.append(httpx.AsyncClient(timeout=timeout, follow_redirects=True))
    return clients


async def run_trio_isolated(
    async_fn: Callable[[], Awaitable[T]],
    *,
    thread_prefix: str = "trio-worker",
) -> T:
    """Execute a Trio coroutine in a dedicated worker thread off the asyncio loop."""

    def _runner() -> T:
        return trio.run(async_fn)

    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix=thread_prefix) as executor:
        return await loop.run_in_executor(executor, _runner)


__all__ = ["build_httpx_clients", "run_trio_isolated"]
