"""Offline email & Gmail structural analysis provider (zero network calls, zero API keys).

Audit summary:
- Tier: OFFLINE (pure domain canonicalization, disposable check, variant & pivot extraction).
- Signals: Canonical Gmail address, search variants, disposable domain warning, pivot username.
- Confidence: HIGH for structural normalization and curated disposable domain matching.
"""

from __future__ import annotations

import time

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, SettingsPort
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result


class OfflineEmailAnalysisProvider:
    """Emits structured offline intelligence for Gmail canonicalization and disposable domains."""

    metadata = ProviderMetadata(
        provider_id="email_offline_analysis",
        display_name="Offline Email & Gmail Analysis",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.OFFLINE,
        description="Canonicalizes Gmail/Googlemail aliases, checks 240+ disposable domains, and derives variants offline.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        del context
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        findings: list[Finding] = [
            Finding(
                category=FindingCategory.DNS_INFRA,
                label="Canonical Email",
                value=target.canonical_email,
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={
                    "normalized": target.normalized,
                    "is_gmail_family": target.is_gmail_family,
                    "search_variants": list(target.search_variants),
                },
            )
        ]

        if target.is_gmail_family and target.canonical_email != target.normalized:
            findings.append(
                Finding(
                    category=FindingCategory.IDENTITY,
                    label="Gmail Alias Normalized",
                    value=f"{target.normalized} -> {target.canonical_email}",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )

        if target.is_disposable:
            findings.append(
                Finding(
                    category=FindingCategory.REPUTATION,
                    label="Disposable Email Domain",
                    value=target.domain,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"disposable": True},
                )
            )

        notes: list[str] = []
        if target.pivot_username:
            notes.append(f"Derived non-generic username pivot candidate: {target.pivot_username}")
        else:
            notes.append("Generic or short local-part: automatic username pivot will be skipped")

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            notes=notes,
            raw_data={
                "canonical_email": target.canonical_email,
                "is_gmail_family": target.is_gmail_family,
                "is_disposable": target.is_disposable,
                "search_variants": list(target.search_variants),
                "pivot_username": target.pivot_username,
            },
        )


__all__ = ["OfflineEmailAnalysisProvider"]
