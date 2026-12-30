"""Phone web dorks provider using format variants, regional directories, and strict matching.

Audit summary:
- Tier: FREE (SearchBackend cascade: SearXNG -> ddgs -> Serper -> SerpApi).
- Fixes vs legacy & v2.0.0: proper URL encoding via SearchBackendPort, Central America/Caribbean
  directories (including SV), backend-aware query complexity, and strict post-search filtering
  (`hit_matches_phone`) eliminating unrelated hits from ddgs.
- Confidence: MEDIUM.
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
from soranin.domain.rules import hit_matches_phone
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import make_result

COUNTRY_DIRECTORY_DOMAINS: dict[str, str] = {
    "ES": "paginasblancas.es",
    "US": "whitepages.com",
    "CA": "canada411.ca",
    "MX": "seccionamarilla.com.mx",
    "AR": "paginasamarillas.com.ar",
    "BR": "telelistas.net",
    "GB": "yell.com",
    "UK": "yell.com",
    "FR": "pagesjaunes.fr",
    "DE": "dastelefonbuch.de",
    "IT": "paginebianche.it",
    "PT": "paginasbrancas.pt",
    "CO": "paginasamarillas.com.co",
    "CL": "paginasblancas.cl",
    "PE": "paginasamarillas.com.pe",
    "EC": "paginasamarillas.com.ec",
    "UY": "paginasamarillas.com.uy",
    "VE": "pac.com.ve",
    "SV": "paginasamarillas.com.sv",
    "GT": "paginasamarillas.com.gt",
    "HN": "paginasamarillas.com.hn",
    "NI": "paginasamarillas.com.ni",
    "CR": "paginasamarillas.co.cr",
    "PA": "paginasamarillas.com.pa",
    "DO": "paginasamarillas.com.do",
}


def _supports_advanced(backend: SearchBackendPort, settings: SettingsPort) -> bool:
    check = getattr(backend, "supports_advanced_operators", None)
    if callable(check):
        return bool(check(settings))
    return backend.backend_id != "ddgs"


class PhoneDorksProvider:
    """Runs phone dorks using multi-format phone variants with strict post-search filtering."""

    metadata = ProviderMetadata(
        provider_id="phone_dorks",
        display_name="Web Dorks (Phone Variants)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREE,
        description="Runs phone dorks using E.164/local format variants and regional directories.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    @staticmethod
    def build_queries(
        target: PhoneTarget,
        *,
        advanced_operators: bool = True,
    ) -> tuple[str, ...]:
        directory = COUNTRY_DIRECTORY_DOMAINS.get(target.country_iso.upper())
        if not advanced_operators:
            simple: list[str] = [f'"{target.e164}"']
            if target.formatted_international and target.formatted_international != target.e164:
                simple.append(f'"{target.formatted_international}"')
            if target.formatted_national and target.region_description:
                simple.append(f'"{target.formatted_national}" "{target.region_description}"')
            elif target.national_number:
                simple.append(f'"{target.national_number}" "{target.calling_code}"')
            if directory and target.national_number:
                simple.append(f'"{target.national_number}" site:{directory}')
            return tuple(simple)

        top_variants = target.search_variants[:3] or (target.e164,)
        variant_clause = " OR ".join(f'"{variant}"' for variant in top_variants)

        queries: list[str] = [
            variant_clause,
            f"({variant_clause}) (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)",
            f"({variant_clause}) (filetype:pdf OR filetype:xlsx OR site:pastebin.com)",
        ]
        if directory:
            queries.append(f"site:{directory} ({variant_clause})")
        return tuple(queries)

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

        national = target.national_number or target.digits_only
        for idx, query in enumerate(queries):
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
                if not hit_matches_phone(
                    hit.url,
                    hit.title,
                    hit.snippet,
                    calling_code=target.calling_code,
                    national_number=national,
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
                "country_iso": target.country_iso,
                "backends_used": backends_used,
                "queries_run": len(queries),
                "filtered_noise_count": filtered_noise_count,
            },
        )


__all__ = ["COUNTRY_DIRECTORY_DOMAINS", "PhoneDorksProvider"]
