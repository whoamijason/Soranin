"""LeakCheck public breach metadata API provider (zero API keys).

Audit summary:
- Tier: FREE (public metadata endpoint, no key required).
- Signals: HTTP 200 with `success=True` and `found > 0` -> FOUND; `found == 0` -> NOT_FOUND.
- Confidence: HIGH.
- Privacy: Public endpoint returns breach names/dates and field names only (zero plaintext passwords).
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


class LeakCheckPublicProvider:
    """Queries LeakCheck public API for breach source names and leaked field classes."""

    ENDPOINT = "https://leakcheck.io/api/public"

    metadata = ProviderMetadata(
        provider_id="email_leakcheck_public",
        display_name="LeakCheck (Public)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Free zero-key breach source lookup (returns source names & exposed field classes only).",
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
            params={"check": target.canonical_email},
            headers={"Accept": "application/json"},
            use_cache=context.use_cache,
            cache_key=f"leakcheck_pub:{target.canonical_email}",
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="LeakCheck Public rate limit reached (429)",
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
                error=f"Invalid LeakCheck JSON: {exc}",
            )

        if not isinstance(payload, dict) or not payload.get("success"):
            err = str(payload.get("error", "")) if isinstance(payload, dict) else ""
            if "not found" in err.lower():
                return make_result(
                    self.metadata,
                    status=ProviderStatus.NOT_FOUND,
                    start_perf=start,
                    from_cache=response.from_cache,
                )
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR if err else ProviderStatus.NOT_FOUND,
                start_perf=start,
                error=err or None,
                from_cache=response.from_cache,
            )

        found_count = int(payload.get("found", 0) or 0)
        sources = payload.get("sources", []) or []
        fields = [str(f) for f in (payload.get("fields", []) or []) if str(f).strip()]
        if found_count <= 0 and not sources:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        findings: list[Finding] = []
        for src in sources:
            if not isinstance(src, dict):
                continue
            name = sanitize_text(str(src.get("name") or "Unknown Breach"), 100)
            date = sanitize_text(str(src.get("date") or "Unknown Date"), 40)
            findings.append(
                Finding(
                    category=FindingCategory.BREACH,
                    label="Data Breach (LeakCheck)",
                    value=f"{name} ({date})",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"breach_name": name, "date": date, "fields": fields},
                )
            )

        if not findings and found_count > 0:
            findings.append(
                Finding(
                    category=FindingCategory.BREACH,
                    label="LeakCheck Exposure Summary",
                    value=f"{found_count} breach record(s)",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"found": found_count, "fields": fields},
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data={"found": found_count, "fields": fields, "sources_count": len(sources)},
        )


__all__ = ["LeakCheckPublicProvider"]
