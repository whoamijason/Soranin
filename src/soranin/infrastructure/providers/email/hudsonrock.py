"""Hudson Rock Cavalier community infostealer lookup provider (zero API keys).

Audit summary:
- Tier: FREE (public OSINT community endpoint).
- Signals: HTTP 200 with non-empty `stealers` list -> FOUND; empty `stealers` -> NOT_FOUND.
- Confidence: HIGH.
- Privacy: Reports stealer infection metadata (date, malware family, compromised domains) without plaintext credentials.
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
from soranin.domain.rules import sanitize_text
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result


class HudsonRockProvider:
    """Checks Hudson Rock Cavalier OSINT API for infostealer log exposure."""

    ENDPOINT = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"

    metadata = ProviderMetadata(
        provider_id="email_hudsonrock",
        display_name="Hudson Rock (Infostealers)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Detects email presence in infostealer malware logs via Cavalier community API.",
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

        response = await context.http_client.request(
            "GET",
            self.ENDPOINT,
            params={"email": target.canonical_email},
            headers={"Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"hudsonrock:{target.canonical_email}",
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="Hudson Rock rate limit reached (429)",
            )
        if response.status == 404:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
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
                error=f"Invalid Hudson Rock JSON: {exc}",
            )

        stealers = payload.get("stealers", []) if isinstance(payload, dict) else []
        if not stealers:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
                raw_data={
                    "message": payload.get("message", "") if isinstance(payload, dict) else ""
                },
            )

        findings: list[Finding] = []
        for idx, entry in enumerate(stealers, start=1):
            if not isinstance(entry, dict):
                continue
            date_compromised = sanitize_text(
                str(entry.get("date_compromised") or "Unknown date"), 40
            )
            stealer_family = sanitize_text(str(entry.get("stealer_family") or "Infostealer"), 60)
            os_name = sanitize_text(str(entry.get("operating_system") or ""), 80)
            total_corp = entry.get("total_corporate_services", 0)
            total_user = entry.get("total_user_services", 0)
            findings.append(
                Finding(
                    category=FindingCategory.INFOSTEALER,
                    label=f"Infostealer Log #{idx}",
                    value=f"{stealer_family} ({date_compromised})",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={
                        "date_compromised": date_compromised,
                        "stealer_family": stealer_family,
                        "operating_system": os_name,
                        "total_corporate_services": total_corp,
                        "total_user_services": total_user,
                    },
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data={"stealers_count": len(findings)},
        )


__all__ = ["HudsonRockProvider"]
