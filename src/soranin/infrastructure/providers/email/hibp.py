"""Have I Been Pwned (HIBP) optional paid breach lookup provider.

Audit summary:
- Tier: PAID (optional enhancement when HIBP_API_KEY is configured).
- Signals: HTTP 200 -> FOUND; HTTP 404 -> NOT_FOUND; HTTP 429 -> RATE_LIMITED.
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
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import has_required_env, make_result


class HibpProvider:
    """Queries HIBP v3 breachedaccount API when HIBP_API_KEY is provided."""

    ENDPOINT_TPL = (
        "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    )

    metadata = ProviderMetadata(
        provider_id="email_hibp",
        display_name="Have I Been Pwned (HIBP)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.PAID,
        description="Optional paid breach catalog lookup via HIBP v3 API.",
        required_env_vars=("HIBP_API_KEY",),
    )

    def is_available(self, settings: SettingsPort) -> bool:
        return has_required_env(self.metadata, settings)

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )
        api_key = context.settings.get_secret("HIBP_API_KEY")
        if not api_key:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
            )

        url = self.ENDPOINT_TPL.format(email=quote(target.canonical_email, safe=""))
        response = await context.http_client.request(
            "GET",
            url,
            headers={
                "hibp-api-key": api_key,
                "User-Agent": "Soranin-OSINT/2.0",
                "Accept": "application/json",
            },
            use_cache=context.use_cache,
            cache_key=f"hibp:{target.canonical_email}",
            contains_secrets=True,
        )

        if response.status == 404:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )
        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="HIBP rate limit reached (429)",
            )
        if not response.ok:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=response.error or f"HTTP {response.status}",
            )

        try:
            breaches = json.loads(response.text)
        except json.JSONDecodeError as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Invalid HIBP JSON: {exc}",
            )

        if not isinstance(breaches, list) or not breaches:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        findings = [
            Finding(
                category=FindingCategory.BREACH,
                label=f"HIBP Breach ({b.get('Name', 'Unknown')})",
                value=f"{b.get('Name', 'Unknown')} ({b.get('BreachDate', 'N/A')})",
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={
                    "breach_name": b.get("Name", ""),
                    "domain": b.get("Domain", ""),
                    "date": b.get("BreachDate", ""),
                    "data_classes": b.get("DataClasses", []),
                },
            )
            for b in breaches
            if isinstance(b, dict)
        ]

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data={"breaches_count": len(findings)},
        )


__all__ = ["HibpProvider"]
