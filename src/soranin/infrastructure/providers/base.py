"""Shared helpers for Soranin OSINT providers."""

from __future__ import annotations

import time
from typing import Any

from soranin.domain.enums import ConfidenceLevel, ProviderStatus
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import SettingsPort


def elapsed_ms(start_perf: float) -> float:
    """Compute elapsed milliseconds from a perf_counter start timestamp."""
    return (time.perf_counter() - start_perf) * 1000.0


def has_required_env(metadata: ProviderMetadata, settings: SettingsPort) -> bool:
    """Return True if all required environment secrets for the provider are present."""
    return all(bool(settings.get_secret(var)) for var in metadata.required_env_vars)


def make_result(
    metadata: ProviderMetadata,
    *,
    status: ProviderStatus,
    start_perf: float,
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
    findings: list[Finding] | tuple[Finding, ...] = (),
    pivot_candidates: list[str] | tuple[str, ...] = (),
    from_cache: bool = False,
    error: str | None = None,
    notes: list[str] | tuple[str, ...] = (),
    raw_data: dict[str, Any] | None = None,
) -> ProviderResult:
    """Construct a normalized ProviderResult with consistent timing and metadata."""
    return ProviderResult(
        provider_id=metadata.provider_id,
        display_name=metadata.display_name,
        tier=metadata.tier,
        status=status,
        confidence=confidence,
        findings=tuple(findings),
        pivot_candidates=tuple(dict.fromkeys(p.strip() for p in pivot_candidates if p.strip())),
        latency_ms=elapsed_ms(start_perf),
        from_cache=from_cache,
        error=error,
        notes=tuple(notes),
        raw_data=raw_data or {},
    )


__all__ = ["elapsed_ms", "has_required_env", "make_result"]
