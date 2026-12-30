"""EmailRep.io optional freemium email reputation provider.

Audit summary:
- Tier: FREEMIUM (Community Tier: 250 queries/month free with EMAILREP_API_KEY).
- Signals: HTTP 200 JSON returning reputation, suspicious flag, breach/credential leak flags, profiles.
- Confidence: MEDIUM/HIGH.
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


class EmailRepProvider:
    """Queries EmailRep.io when EMAILREP_API_KEY is configured."""

    ENDPOINT_TPL = "https://emailrep.io/{email}"

    metadata = ProviderMetadata(
        provider_id="email_emailrep",
        display_name="EmailRep.io (Reputation)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREEMIUM,
        description="Optional reputation, breach signal, and social profile enrichment (250/mo free).",
        required_env_vars=("EMAILREP_API_KEY",),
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
        api_key = context.settings.get_secret("EMAILREP_API_KEY")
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
                "Key": api_key,
                "User-Agent": "Soranin-OSINT/2.0",
                "Accept": "application/json",
            },
            use_cache=context.use_cache,
            cache_key=f"emailrep:{target.canonical_email}",
            contains_secrets=True,
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="EmailRep daily/monthly rate limit reached (429)",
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
                error=f"Invalid EmailRep JSON: {exc}",
            )

        if not isinstance(payload, dict):
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        details = payload.get("details") or {}
        reputation = str(payload.get("reputation") or "unknown")
        suspicious = bool(payload.get("suspicious", False))
        findings: list[Finding] = [
            Finding(
                category=FindingCategory.REPUTATION,
                label="EmailRep Reputation",
                value=f"{reputation} (suspicious={suspicious})",
                confidence=ConfidenceLevel.MEDIUM,
                source=self.metadata.provider_id,
                details={
                    "reputation": reputation,
                    "suspicious": suspicious,
                    "references": payload.get("references", 0),
                    "data_breach": bool(details.get("data_breach", False)),
                    "credentials_leaked": bool(details.get("credentials_leaked", False)),
                    "disposable": bool(details.get("disposable", False)),
                },
            )
        ]

        for profile in details.get("profiles", []) or []:
            prof_str = str(profile).strip()
            if prof_str:
                findings.append(
                    Finding(
                        category=FindingCategory.ACCOUNT,
                        label=f"EmailRep Profile ({prof_str})",
                        value=prof_str,
                        confidence=ConfidenceLevel.MEDIUM,
                        source=self.metadata.provider_id,
                    )
                )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.MEDIUM,
            findings=findings,
            from_cache=response.from_cache,
            raw_data=payload,
        )


__all__ = ["EmailRepProvider"]
