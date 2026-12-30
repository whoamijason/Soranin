"""Composition root assembling concrete infrastructure, providers, and orchestrator."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from soranin.application.correlation import CorrelationEngine
from soranin.application.orchestrator import InvestigationOrchestrator
from soranin.application.registry import ProviderRegistry
from soranin.domain.ports import OSINTProvider
from soranin.infrastructure.cache.sqlite_cache import SQLiteCache
from soranin.infrastructure.config.settings import Settings
from soranin.infrastructure.exporters import default_exporters
from soranin.infrastructure.http.client import AioHttpClient
from soranin.infrastructure.providers.email import (
    DnsMxProvider,
    EmailDorksProvider,
    EmailRepProvider,
    GitHubOsintProvider,
    GoogleCalendarPublicProvider,
    GravatarProvider,
    HibpProvider,
    HoleheProvider,
    HudsonRockProvider,
    IntelXProvider,
    LeakCheckPublicProvider,
    OfflineEmailAnalysisProvider,
    PgpWkdProvider,
    UsernamePivotProvider,
    XposedOrNotProvider,
)
from soranin.infrastructure.providers.phone import (
    IgnorantProvider,
    LibPhoneNumberParser,
    LibPhoneNumberProvider,
    NumLookupProvider,
    NumVerifyProvider,
    PhoneDorksProvider,
    SpamReputationProvider,
    TelegramPublicProvider,
    VeriphoneProvider,
    WhatsAppAssistedProvider,
)
from soranin.infrastructure.search.cascade import CascadeSearchBackend

logger = logging.getLogger(__name__)


@dataclass
class SoraninAppContainer:
    """Runtime container holding wired application dependencies."""

    settings: Settings
    registry: ProviderRegistry
    http_client: AioHttpClient
    cache: SQLiteCache
    search_backend: CascadeSearchBackend
    phone_parser: LibPhoneNumberParser
    orchestrator: InvestigationOrchestrator

    async def close(self) -> None:
        await self.http_client.close()


def build_default_registry(phone_parser: LibPhoneNumberParser | None = None) -> ProviderRegistry:
    """Register all Email and Phone OSINT providers explicitly (no silent import swallowing)."""
    parser = phone_parser or LibPhoneNumberParser()
    registry = ProviderRegistry()

    providers: list[OSINTProvider] = [
        # Email / Gmail providers (offline & zero-key first, then optional freemium/paid)
        OfflineEmailAnalysisProvider(),
        DnsMxProvider(),
        GravatarProvider(),
        XposedOrNotProvider(),
        HudsonRockProvider(),
        LeakCheckPublicProvider(),
        PgpWkdProvider(),
        GitHubOsintProvider(),
        GoogleCalendarPublicProvider(),
        HoleheProvider(),
        EmailDorksProvider(),
        EmailRepProvider(),
        HibpProvider(),
        IntelXProvider(),
        UsernamePivotProvider(),
        # Phone providers (offline first, then free, then optional freemium)
        LibPhoneNumberProvider(parser=parser),
        IgnorantProvider(),
        TelegramPublicProvider(),
        WhatsAppAssistedProvider(),
        SpamReputationProvider(),
        PhoneDorksProvider(),
        VeriphoneProvider(),
        NumLookupProvider(),
        NumVerifyProvider(),
    ]

    for provider in providers:
        registry.register(provider)

    return registry


def _read_legacy_proxies() -> tuple[str, ...]:
    """Read optional PROXIES_LIST from root config.py if present for backward compatibility."""
    try:
        import config as legacy_config

        proxies = getattr(legacy_config, "PROXIES_LIST", [])
        if isinstance(proxies, (list, tuple)):
            return tuple(str(p).strip() for p in proxies if str(p).strip())
    except Exception as exc:
        logger.debug("No legacy config.PROXIES_LIST loaded: %s", exc)
    return ()


def create_container(settings: Settings | None = None) -> SoraninAppContainer:
    """Assemble and wire the complete Soranin application graph."""
    resolved_settings = settings or Settings.from_env(extra_proxies=_read_legacy_proxies())
    cache = SQLiteCache(
        db_path=resolved_settings.cache_db_path,
        default_ttl_seconds=resolved_settings.cache_ttl_seconds,
    )
    http_client = AioHttpClient(resolved_settings, cache=cache)
    phone_parser = LibPhoneNumberParser()
    search_backend = CascadeSearchBackend()
    registry = build_default_registry(phone_parser=phone_parser)
    orchestrator = InvestigationOrchestrator(
        registry=registry,
        http_client=http_client,
        settings=resolved_settings,
        correlation=CorrelationEngine(),
        search_backend=search_backend,
        phone_parser=phone_parser,
        exporters=default_exporters(),
    )
    return SoraninAppContainer(
        settings=resolved_settings,
        registry=registry,
        http_client=http_client,
        cache=cache,
        search_backend=search_backend,
        phone_parser=phone_parser,
        orchestrator=orchestrator,
    )


__all__ = ["SoraninAppContainer", "build_default_registry", "create_container"]
