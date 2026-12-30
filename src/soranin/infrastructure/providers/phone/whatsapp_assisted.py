"""Honest assisted WhatsApp verification link provider (eliminates wa.me false positives).

Audit summary:
- Tier: OFFLINE (generates official wa.me click-to-chat verification URL without false HTTP 200 claims).
- Signals: Never claims account existence via HTTP 200 scraping; returns MANUAL_CHECK status.
- Confidence: LOW (requires investigator manual confirmation in WhatsApp client).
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
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import make_result


class WhatsAppAssistedProvider:
    """Provides a verified click-to-chat link instead of false-positive HTTP 200 scraping."""

    metadata = ProviderMetadata(
        provider_id="phone_whatsapp_assisted",
        display_name="WhatsApp (Assisted Verification Link)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.OFFLINE,
        description="Generates an official wa.me manual verification link (avoids HTTP 200 false positives).",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        del context
        start = time.perf_counter()
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )

        wa_url = f"https://wa.me/{target.digits_only}"
        finding = Finding(
            category=FindingCategory.MANUAL_LINK,
            label="WhatsApp Direct Check Link",
            value=wa_url,
            confidence=ConfidenceLevel.LOW,
            source=self.metadata.provider_id,
            details={"platform": "WhatsApp", "e164": target.e164},
            caveat="Public wa.me URLs return HTTP 200 regardless of registration; verify manually in WhatsApp.",
        )

        return make_result(
            self.metadata,
            status=ProviderStatus.MANUAL_CHECK,
            start_perf=start,
            confidence=ConfidenceLevel.LOW,
            findings=[finding],
            notes=(
                "WhatsApp presence cannot be verified reliably via unauthenticated HTTP GET; "
                "open the manual link to confirm.",
            ),
            raw_data={"manual_url": wa_url},
        )


__all__ = ["WhatsAppAssistedProvider"]
