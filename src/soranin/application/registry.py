"""Explicit provider registry decoupling orchestrator from concrete infrastructure."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from soranin.domain.enums import ProviderTier, TargetType
from soranin.domain.models import ProviderMetadata
from soranin.domain.ports import OSINTProvider, SettingsPort

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProviderAvailability:
    """Describes a registered provider and whether it can currently run."""

    metadata: ProviderMetadata
    available: bool
    missing_env_vars: tuple[str, ...] = ()


class ProviderRegistry:
    """Holds OSINT providers partitioned by target type with visibility on failures."""

    def __init__(self) -> None:
        self._providers: dict[TargetType, list[OSINTProvider]] = {
            TargetType.EMAIL: [],
            TargetType.PHONE: [],
        }
        self._by_id: dict[str, OSINTProvider] = {}

    def register(self, provider: OSINTProvider) -> None:
        meta = provider.metadata
        if meta.provider_id in self._by_id:
            logger.warning("Replacing duplicate provider registration: %s", meta.provider_id)
            self._providers[meta.target_type] = [
                p
                for p in self._providers[meta.target_type]
                if p.metadata.provider_id != meta.provider_id
            ]
        self._by_id[meta.provider_id] = provider
        self._providers[meta.target_type].append(provider)

    def get_for_target(
        self,
        target_type: TargetType,
        *,
        include_pivot: bool = True,
    ) -> tuple[OSINTProvider, ...]:
        providers = self._providers.get(target_type, [])
        if include_pivot:
            return tuple(providers)
        return tuple(p for p in providers if not p.metadata.is_pivot_provider)

    def get_pivot_providers(self, target_type: TargetType) -> tuple[OSINTProvider, ...]:
        return tuple(
            p for p in self._providers.get(target_type, []) if p.metadata.is_pivot_provider
        )

    def get_by_id(self, provider_id: str) -> OSINTProvider | None:
        return self._by_id.get(provider_id)

    def inspect_availability(
        self,
        settings: SettingsPort,
        target_type: TargetType | None = None,
    ) -> tuple[ProviderAvailability, ...]:
        types = (target_type,) if target_type is not None else (TargetType.EMAIL, TargetType.PHONE)
        items: list[ProviderAvailability] = []
        for t_type in types:
            for provider in self._providers.get(t_type, []):
                meta = provider.metadata
                missing = tuple(
                    var for var in meta.required_env_vars if not settings.get_secret(var)
                )
                available = provider.is_available(settings)
                items.append(
                    ProviderAvailability(
                        metadata=meta,
                        available=available,
                        missing_env_vars=missing,
                    )
                )
        return tuple(items)

    def count_by_tier(self, target_type: TargetType) -> dict[ProviderTier, int]:
        counts: dict[ProviderTier, int] = {}
        for provider in self._providers.get(target_type, []):
            tier = provider.metadata.tier
            counts[tier] = counts.get(tier, 0) + 1
        return counts


__all__ = ["ProviderAvailability", "ProviderRegistry"]
