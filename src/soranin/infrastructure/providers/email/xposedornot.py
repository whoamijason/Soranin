"""XposedOrNot free public breach lookup provider (zero API keys).

Audit summary:
- Tier: FREE (public REST API, no key required).
- Signals: HTTP 200 with non-empty `breaches` list -> FOUND; HTTP 404 or `Error: Not found` -> NOT_FOUND.
- Confidence: HIGH.
- Privacy: Records breach names/metadata only, never plaintext credentials.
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
from soranin.infrastructure.providers.base import make_result


class XposedOrNotProvider:
    """Queries XposedOrNot public API to discover historical email breaches without an API key."""

    ENDPOINT_TPL = "https://api.xposedornot.com/v1/check-email/{email}"

    metadata = ProviderMetadata(
        provider_id="email_xposedornot",
        display_name="XposedOrNot (Public Breaches)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Free zero-key data breach lookup (default alternative to HIBP).",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        encoded_email = quote(target.canonical_email, safe="")
        url = self.ENDPOINT_TPL.format(email=encoded_email)
        response = await context.http_client.request(
            "GET",
            url,
            headers={"Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"xposedornot:{target.canonical_email}",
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
                error="XposedOrNot rate limit reached (429)",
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
                error=f"Invalid XposedOrNot JSON: {exc}",
            )

        if not isinstance(payload, dict) or payload.get("Error") == "Not found":
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        raw_breaches = payload.get("breaches", [])
        breach_names: list[str] = []
        for item in raw_breaches:
            if isinstance(item, list):
                breach_names.extend(str(name).strip() for name in item if str(name).strip())
            elif isinstance(item, str) and item.strip():
                breach_names.append(item.strip())

        unique_breaches = list(dict.fromkeys(breach_names))
        findings = [
            Finding(
                category=FindingCategory.BREACH,
                label="Data Breach (XposedOrNot)",
                value=name,
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={"breach_name": name},
            )
            for name in unique_breaches
        ]

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data={"breaches": unique_breaches},
        )


__all__ = ["XposedOrNotProvider"]
