"""NumVerify optional freemium phone provider (fixed to HTTPS, no longer mandatory).

Audit summary:
- Tier: FREEMIUM (optional enhancement when NUMVERIFY_KEY is set).
- Security fix: upgraded from plaintext http://apilayer.net to https://apilayer.net.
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


class NumVerifyProvider:
    """Optional NumVerify API adapter over HTTPS (no longer required for Ignorant/dorks)."""

    ENDPOINT = "https://apilayer.net/api/validate"

    metadata = ProviderMetadata(
        provider_id="phone_numverify",
        display_name="NumVerify (Freemium Carrier)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREEMIUM,
        description="Optional NumVerify carrier and line-type enrichment over HTTPS.",
        required_env_vars=("NUMVERIFY_KEY",),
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
        api_key = context.settings.get_secret("NUMVERIFY_KEY")
        if not api_key:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
            )

        response = await context.http_client.request(
            "GET",
            self.ENDPOINT,
            params={
                "access_key": api_key,
                "number": target.e164,
                "country_code": "",
                "format": 1,
            },
            headers={"Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"numverify:{target.e164}",
            contains_secrets=True,
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="NumVerify rate limit/quota reached (429)",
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
                error=f"Invalid NumVerify JSON: {exc}",
            )

        if not isinstance(payload, dict):
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        if payload.get("success") is False and isinstance(payload.get("error"), dict):
            err_info = str(payload["error"].get("info") or "NumVerify API error")
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=err_info,
                raw_data=payload,
            )

        if not payload.get("valid"):
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
                raw_data=payload,
            )

        findings: list[Finding] = []
        if payload.get("carrier"):
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Carrier (NumVerify)",
                    value=str(payload["carrier"]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        if payload.get("line_type"):
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Line Type (NumVerify)",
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
                    label="Location (NumVerify)",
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


__all__ = ["NumVerifyProvider"]
