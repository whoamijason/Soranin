"""Crowdsourced phone spam / caller reputation lookup via public search cascade.

Audit summary:
- Tier: FREE (queries public reputation directories via the SearchBackend cascade).
- Signals: Public indexed pages on WhoCalledMe, Tellows, Listaspam, ShouldIAnswer, SpamCalls
  STRICTLY verified via `hit_matches_phone` to eliminate unrelated phone reports.
- Confidence: LOW (crowdsourced tags can contain noise or spoofing; always annotated with caveat).
- Anti-bot compliance: Never attempts to bypass CAPTCHAs or scrape blocked Caller-ID apps directly.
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
from soranin.domain.ports import ExecutionContext, SearchBackendPort, SettingsPort
from soranin.domain.rules import hit_matches_phone
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import make_result

REPUTATION_SITES: tuple[str, ...] = (
    "tellows.com",
    "tellows.es",
    "listaspam.com",
    "whocalledme.com",
    "shouldianswer.com",
    "spamcalls.net",
)


def _supports_advanced(backend: SearchBackendPort, settings: SettingsPort) -> bool:
    check = getattr(backend, "supports_advanced_operators", None)
    if callable(check):
        return bool(check(settings))
    return backend.backend_id != "ddgs"


class SpamReputationProvider:
    """Checks public crowdsourced spam and caller-reputation indexes with strict phone matching."""

    metadata = ProviderMetadata(
        provider_id="phone_spam_reputation",
        display_name="Spam & Caller Reputation (Crowdsourced)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREE,
        description="Searches public spam/reputation directories (Tellows, Listaspam, WhoCalledMe, etc.).",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    @staticmethod
    def build_query(target: PhoneTarget, *, advanced_operators: bool = True) -> str:
        if not advanced_operators:
            term = target.e164
            return f'"{term}" spam OR scam OR tellows OR listaspam'

        site_clause = " OR ".join(f"site:{site}" for site in REPUTATION_SITES)
        number_terms = [target.e164]
        if target.national_number and target.national_number not in number_terms:
            number_terms.append(target.national_number)
        num_clause = " OR ".join(f'"{term}"' for term in number_terms)
        return f"({num_clause}) ({site_clause})"

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )
        if context.search_backend is None:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
                notes=("Search backend disabled; skipping public spam reputation lookup",),
            )

        advanced = _supports_advanced(context.search_backend, context.settings)
        query = self.build_query(target, advanced_operators=advanced)
        batch = await context.search_backend.search(
            query,
            max_results=6,
            http_client=context.http_client,
            settings=context.settings,
            use_cache=context.use_cache,
        )

        if batch.status == ProviderStatus.RATE_LIMITED:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error=batch.error,
            )
        if batch.status == ProviderStatus.ERROR:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=batch.error,
            )

        national = target.national_number or target.digits_only
        findings: list[Finding] = []
        filtered_noise_count = 0
        for hit in batch.hits:
            if not hit_matches_phone(
                hit.url,
                hit.title,
                hit.snippet,
                calling_code=target.calling_code,
                national_number=national,
            ):
                filtered_noise_count += 1
                continue
            findings.append(
                Finding(
                    category=FindingCategory.REPUTATION,
                    label=hit.title or "Crowdsourced Phone Report",
                    value=hit.url,
                    confidence=ConfidenceLevel.LOW,
                    source=self.metadata.provider_id,
                    details={"snippet": hit.snippet, "backend": hit.backend},
                    caveat="Crowdsourced spam/caller-ID reports may contain noise or spoofed caller IDs.",
                )
            )

        notes: list[str] = []
        if filtered_noise_count:
            notes.append(f"Filtered {filtered_noise_count} unrelated spam directory result(s)")

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.LOW,
            findings=findings,
            notes=notes,
            raw_data={
                "backend": batch.backend_used,
                "query": query,
                "hits_count": len(findings),
                "filtered_noise_count": filtered_noise_count,
            },
        )


__all__ = ["REPUTATION_SITES", "SpamReputationProvider"]
