"""Core domain models for findings, provider results, correlation, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)


@dataclass(frozen=True)
class ProviderMetadata:
    """Declarative metadata describing an OSINT provider."""

    provider_id: str
    display_name: str
    target_type: TargetType
    tier: ProviderTier
    description: str
    required_env_vars: tuple[str, ...] = ()
    enabled_by_default: bool = True
    is_pivot_provider: bool = False


@dataclass(frozen=True)
class Finding:
    """Single normalized piece of OSINT intelligence."""

    category: FindingCategory
    label: str
    value: str
    confidence: ConfidenceLevel
    source: str
    details: dict[str, Any] = field(default_factory=dict)
    caveat: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "category": self.category.value,
            "label": self.label,
            "value": self.value,
            "confidence": self.confidence.value,
            "source": self.source,
            "details": self.details,
        }
        if self.caveat:
            payload["caveat"] = self.caveat
        return payload


@dataclass(frozen=True)
class ProviderResult:
    """Normalized execution result from a single OSINT provider."""

    provider_id: str
    display_name: str
    tier: ProviderTier
    status: ProviderStatus
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH
    findings: tuple[Finding, ...] = ()
    pivot_candidates: tuple[str, ...] = ()
    latency_ms: float = 0.0
    from_cache: bool = False
    error: str | None = None
    notes: tuple[str, ...] = ()
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "display_name": self.display_name,
            "tier": self.tier.value,
            "status": self.status.value,
            "confidence": self.confidence.value,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "pivot_candidates": list(self.pivot_candidates),
            "latency_ms": round(self.latency_ms, 2),
            "from_cache": self.from_cache,
            "error": self.error,
            "notes": list(self.notes),
            "raw_data": self.raw_data,
        }


@dataclass(frozen=True)
class CorrelatedProfile:
    """Consolidated cross-provider intelligence profile."""

    identities: tuple[str, ...] = ()
    usernames: tuple[str, ...] = ()
    accounts: tuple[dict[str, Any], ...] = ()
    breaches: tuple[dict[str, Any], ...] = ()
    infostealers: tuple[dict[str, Any], ...] = ()
    recovery_hints: tuple[dict[str, Any], ...] = ()
    avatars: tuple[str, ...] = ()
    locations: tuple[str, ...] = ()
    telecom: dict[str, Any] = field(default_factory=dict)
    dns_infra: dict[str, Any] = field(default_factory=dict)
    crypto_keys: tuple[dict[str, Any], ...] = ()
    reputation_signals: tuple[dict[str, Any], ...] = ()
    web_mentions: tuple[dict[str, Any], ...] = ()
    manual_links: tuple[dict[str, Any], ...] = ()
    pivot_candidates: tuple[str, ...] = ()
    status_summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "identities": list(self.identities),
            "usernames": list(self.usernames),
            "accounts": list(self.accounts),
            "breaches": list(self.breaches),
            "infostealers": list(self.infostealers),
            "recovery_hints": list(self.recovery_hints),
            "avatars": list(self.avatars),
            "locations": list(self.locations),
            "telecom": self.telecom,
            "dns_infra": self.dns_infra,
            "crypto_keys": list(self.crypto_keys),
            "reputation_signals": list(self.reputation_signals),
            "web_mentions": list(self.web_mentions),
            "manual_links": list(self.manual_links),
            "pivot_candidates": list(self.pivot_candidates),
            "status_summary": self.status_summary,
        }


@dataclass(frozen=True)
class InvestigationOptions:
    """User-configurable switches controlling an investigation run."""

    offline_only: bool = False
    free_only: bool = False
    include_dorks: bool = True
    enable_pivot: bool = True
    use_cache: bool = True
    provider_timeout_seconds: float = 25.0
    max_concurrency: int = 15


@dataclass(frozen=True)
class InvestigationReport:
    """Complete investigation output consumed by all exporters and presenters."""

    target: str
    target_type: TargetType
    target_metadata: dict[str, Any]
    provider_results: tuple[ProviderResult, ...]
    correlated: CorrelatedProfile
    options: InvestigationOptions
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    schema_version: str = "2.0"

    @property
    def duration_seconds(self) -> float:
        return max(0.0, (self.completed_at - self.started_at).total_seconds())

    @property
    def total_findings(self) -> int:
        return sum(len(result.findings) for result in self.provider_results)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "target": self.target,
            "type": self.target_type.value,
            "date": self.started_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "duration_seconds": round(self.duration_seconds, 2),
            "total_findings": self.total_findings,
            "target_metadata": self.target_metadata,
            "options": {
                "offline_only": self.options.offline_only,
                "free_only": self.options.free_only,
                "include_dorks": self.options.include_dorks,
                "enable_pivot": self.options.enable_pivot,
                "use_cache": self.options.use_cache,
            },
            "correlated_profile": self.correlated.to_dict(),
            "providers": [result.to_dict() for result in self.provider_results],
        }


__all__ = [
    "CorrelatedProfile",
    "Finding",
    "InvestigationOptions",
    "InvestigationReport",
    "ProviderMetadata",
    "ProviderResult",
]
