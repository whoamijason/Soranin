"""NumLookupAPI optional freemium phone lookup provider (~250 free requests/month).

Audit summary:
- Tier: FREEMIUM (HTTPS header auth with NUMLOOKUP_API_KEY).
- Signals: HTTP 200 JSON returning `valid`, `carrier`, `line_type`, `country_name`, `location`.
- Confidence: HIGH.
"""

from __future__ import annotations

import json
import time
from urllib.parse import quote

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


class NumLookupProvider:
    """Enriches phone metadata via NumLookupAPI over HTTPS when NUMLOOKUP_API_KEY is set."""

    ENDPOINT_TPL = "https://api.numlookupapi.com/v1/validate/{phone}"

    metadata = ProviderMetadata(
        provider_id="phone_numlookup",
        display_name="NumLookupAPI (Freemium Carrier)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREEMIUM,
        description="Optional carrier, VoIP, and line-type enrichment (~250/mo free).",
        required_env_vars=("NUMLOOKUP_API_KEY",),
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
        api_key = context.settings.get_secret("NUMLOOKUP_API_KEY")
        if not api_key:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
            )

        url = self.ENDPOINT_TPL.format(phone=quote(target.e164, safe=""))
        response = await context.http_client.request(
            "GET",
            url,
            headers={"apikey": api_key, "Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"numlookup:{target.e164}",
            contains_secrets=True,
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="NumLookupAPI rate limit/quota reached (429)",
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
                error=f"Invalid NumLookupAPI JSON: {exc}",
            )

        if not isinstance(payload, dict) or not payload.get("valid"):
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
                    label="Carrier (NumLookupAPI)",
                    value=str(payload["carrier"]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        if payload.get("line_type"):
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Line Type (NumLookupAPI)",
                    value=str(payload["line_type"]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        loc = format_location(
            str(payload.get("location") or ""),
            str(payload.get("country_name") or ""),
        )
        if loc:
            findings.append(
                Finding(
                    category=FindingCategory.LOCATION,
                    label="Location (NumLookupAPI)",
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


__all__ = ["NumLookupProvider"]
