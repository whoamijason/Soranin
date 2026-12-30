"""Veriphone optional freemium phone lookup provider (~1,000 free requests/month).

Audit summary:
- Tier: FREEMIUM (generous free tier via VERIPHONE_API_KEY over HTTPS).
- Signals: HTTP 200 JSON with `phone_valid`, `phone_type`, `carrier`, `country`, `phone_region`.
- Confidence: HIGH.
"""

from __future__ import annotations

import json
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
from soranin.domain.rules import format_location
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import has_required_env, make_result


class VeriphoneProvider:
    """Enriches phone metadata via Veriphone HTTPS API when VERIPHONE_API_KEY is set."""

    ENDPOINT = "https://api.veriphone.io/v2/verify"

    metadata = ProviderMetadata(
        provider_id="phone_veriphone",
        display_name="Veriphone (Freemium Carrier)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREEMIUM,
        description="Optional phone validation and carrier enrichment (~1,000/mo free, no credit card).",
        required_env_vars=("VERIPHONE_API_KEY",),
    )

    def is_available(self, settings: SettingsPort) -> bool:
        return has_required_env(self.metadata, settings)

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )
        api_key = context.settings.get_secret("VERIPHONE_API_KEY")
        if not api_key:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
            )

        response = await context.http_client.request(
            "GET",
            self.ENDPOINT,
            params={"phone": target.e164, "key": api_key},
            headers={"Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"veriphone:{target.e164}",
            contains_secrets=True,
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="Veriphone quota/rate limit reached (429)",
            )
        if not response.ok:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=response.error or f"HTTP {response.status}",
            )

        try:
            payload = json.loads(response.text)
        except json.JSONDecodeError as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Invalid Veriphone JSON: {exc}",
            )

        if not isinstance(payload, dict) or not payload.get("phone_valid"):
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
                raw_data=payload if isinstance(payload, dict) else {},
            )

        findings: list[Finding] = []
        if payload.get("carrier"):
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Carrier (Veriphone)",
                    value=str(payload["carrier"]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        if payload.get("phone_type"):
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Line Type (Veriphone)",
                    value=str(payload["phone_type"]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        loc = format_location(
            str(payload.get("phone_region") or ""),
            str(payload.get("country") or ""),
        )
        if loc:
            findings.append(
                Finding(
                    category=FindingCategory.LOCATION,
                    label="Location (Veriphone)",
                    value=loc,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data=payload,
        )


__all__ = ["VeriphoneProvider"]
