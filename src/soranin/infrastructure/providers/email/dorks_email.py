"""Email web dorks provider backed by the SearchBackend cascade (SearXNG -> ddgs -> Serper -> SerpApi).

Audit summary:
- Tier: FREE (defaults to SearXNG or zero-key ddgs; upgrades to Serper/SerpApi if configured).
- Signals: Deduplicated organic hits verified via strict post-search relevance filtering (`hit_matches_email`).
- Confidence: MEDIUM (public web mentions verified to contain the target email or exact username).
"""

from __future__ import annotations

import asyncio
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
from soranin.domain.rules import hit_matches_email
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result


def _supports_advanced(backend: SearchBackendPort, settings: SettingsPort) -> bool:
    check = getattr(backend, "supports_advanced_operators", None)
    if callable(check):
        return bool(check(settings))
    return backend.backend_id != "ddgs"


class EmailDorksProvider:
    """Executes targeted OSINT web dorks for email targets with strict relevance filtering."""

    metadata = ProviderMetadata(
        provider_id="email_dorks",
        display_name="Web Dorks (Email)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Runs targeted search dorks using SearXNG, ddgs, Serper, or SerpApi cascade.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    @staticmethod
    def build_queries(
        target: EmailTarget,
        *,
        advanced_operators: bool = True,
    ) -> tuple[tuple[str, bool], ...]:
        """Return (query, allow_username_match) tuples adapted to search backend capability."""
        if not advanced_operators:
            simple_queries: list[tuple[str, bool]] = [
                (f'"{target.canonical_email}"', False),
                (f'"{target.canonical_email}" github', False),
                (f'"{target.canonical_email}" pastebin', False),
            ]
            if target.pivot_username:
                simple_queries.append((f'"{target.pivot_username}" profile', True))
            return tuple(simple_queries)

        exact_clause = " OR ".join(f'"{v}"' for v in target.search_variants[:2])
        queries: list[tuple[str, bool]] = [
            (exact_clause, False),
            (f'"{target.canonical_email}" site:pastebin.com OR site:github.com', False),
            (f'"{target.canonical_email}" filetype:pdf OR filetype:xlsx OR filetype:csv', False),
        ]
        if target.pivot_username:
            queries.append(
                (f'"{target.canonical_email}" OR "{target.pivot_username}" inurl:profile', True)
            )
        return tuple(queries)

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )
        if context.search_backend is None:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
                notes=("Search backend disabled or not configured",),
            )

        advanced = _supports_advanced(context.search_backend, context.settings)
        queries = self.build_queries(target, advanced_operators=advanced)
        findings: list[Finding] = []
        seen_urls: set[str] = set()
        backends_used: list[str] = []
        filtered_noise_count = 0
        rate_limited = False
        last_error: str | None = None

        for idx, (query, allow_user) in enumerate(queries):
            batch = await context.search_backend.search(
                query,
                max_results=5,
                http_client=context.http_client,
                settings=context.settings,
                use_cache=context.use_cache,
            )
            if batch.backend_used and batch.backend_used not in backends_used:
                backends_used.append(batch.backend_used)
            if batch.status == ProviderStatus.RATE_LIMITED:
                rate_limited = True
                last_error = batch.error
                break
            if batch.status == ProviderStatus.ERROR:
                last_error = batch.error
            for hit in batch.hits:
                if hit.url in seen_urls:
                    continue
                if not hit_matches_email(
                    hit.url,
                    hit.title,
                    hit.snippet,
                    target.search_variants,
                    target.pivot_username,
                    allow_username_match=allow_user,
                ):
                    filtered_noise_count += 1
                    continue
                seen_urls.add(hit.url)
                findings.append(
                    Finding(
                        category=FindingCategory.WEB_MENTION,
                        label=hit.title or "Web Mention",
                        value=hit.url,
                        confidence=ConfidenceLevel.MEDIUM,
                        source=self.metadata.provider_id,
                        details={
                            "snippet": hit.snippet,
                            "backend": hit.backend,
                            "query": hit.query,
                        },
                    )
                )
            if idx < len(queries) - 1:
                await asyncio.sleep(0.3)

        if findings:
            status = ProviderStatus.FOUND
        elif rate_limited:
            status = ProviderStatus.RATE_LIMITED
        elif last_error and not backends_used:
            status = ProviderStatus.ERROR
        else:
            status = ProviderStatus.NOT_FOUND

        notes: list[str] = []
        if filtered_noise_count:
            notes.append(f"Filtered {filtered_noise_count} off-target search result(s)")

        return make_result(
            self.metadata,
            status=status,
            start_perf=start,
            confidence=ConfidenceLevel.MEDIUM,
            findings=findings,
            error=last_error
            if status in {ProviderStatus.RATE_LIMITED, ProviderStatus.ERROR}
            else None,
            notes=notes,
            raw_data={
                "backends_used": backends_used,
                "queries_run": len(queries),
                "filtered_noise_count": filtered_noise_count,
            },
        )


__all__ = ["EmailDorksProvider"]
