"""Async investigation orchestrator coordinating offline, parallel, and pivot phases."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soranin.application.correlation import CorrelationEngine
from soranin.application.registry import ProviderRegistry
from soranin.domain.enums import (
    ConfidenceLevel,
    ProviderStatus,
    ProviderTier,
)
from soranin.domain.models import (
    InvestigationOptions,
    InvestigationReport,
    ProviderResult,
)
from soranin.domain.ports import (
    EventSinkPort,
    ExecutionContext,
    HttpClientPort,
    InvestigationEvent,
    OSINTProvider,
    PhoneParserPort,
    ReportExporterPort,
    SearchBackendPort,
    SettingsPort,
)
from soranin.domain.rules import redact_secrets, sanitize_folder_name
from soranin.domain.targets import EmailTarget, PhoneTarget, Target

logger = logging.getLogger(__name__)

DORK_PROVIDER_IDS = frozenset({"email_dorks", "phone_dorks", "phone_spam_reputation"})


class InvestigationOrchestrator:
    """Coordinates target normalization, parallel provider execution, correlation, and export."""

    def __init__(
        self,
        *,
        registry: ProviderRegistry,
        http_client: HttpClientPort,
        settings: SettingsPort,
        correlation: CorrelationEngine | None = None,
        search_backend: SearchBackendPort | None = None,
        phone_parser: PhoneParserPort | None = None,
        exporters: Sequence[ReportExporterPort] = (),
    ) -> None:
        self._registry = registry
        self._http_client = http_client
        self._settings = settings
        self._correlation = correlation or CorrelationEngine()
        self._search_backend = search_backend
        self._phone_parser = phone_parser
        self._exporters = tuple(exporters)

    def prepare_email(self, raw_email: str) -> EmailTarget:
        return EmailTarget.from_raw(raw_email)

    def prepare_phone(self, raw_phone: str) -> PhoneTarget:
        target = PhoneTarget.from_raw(raw_phone)
        if self._phone_parser is not None:
            parsed = self._phone_parser.parse(target.e164)
            if parsed is not None:
                target = target.with_parsed_metadata(
                    country_iso=parsed.country_iso,
                    calling_code=parsed.calling_code,
                    national_number=parsed.national_number,
                    formatted_international=parsed.formatted_international,
                    formatted_national=parsed.formatted_national,
                    region_description=parsed.region_description,
                    original_carrier=parsed.original_carrier,
                    line_type=parsed.line_type,
                    timezones=parsed.timezones,
                    is_valid_number=parsed.is_valid_number,
                    is_possible_number=parsed.is_possible_number,
                )
        return target

    @staticmethod
    def _emit(sink: EventSinkPort | None, event: InvestigationEvent) -> None:
        if sink is not None:
            sink.emit(event)

    @staticmethod
    def _target_metadata(target: Target) -> dict[str, Any]:
        if isinstance(target, EmailTarget):
            return {
                "normalized": target.normalized,
                "canonical_email": target.canonical_email,
                "domain": target.domain,
                "is_gmail_family": target.is_gmail_family,
                "is_google_workspace": target.is_google_workspace,
                "is_disposable": target.is_disposable,
                "search_variants": list(target.search_variants),
                "pivot_username": target.pivot_username,
            }
        return {
            "e164": target.e164,
            "country_iso": target.country_iso,
            "calling_code": target.calling_code,
            "national_number": target.national_number,
            "formatted_international": target.formatted_international,
            "formatted_national": target.formatted_national,
            "region_description": target.region_description,
            "original_carrier": target.original_carrier,
            "line_type": target.line_type,
            "timezones": list(target.timezones),
            "is_valid_number": target.is_valid_number,
            "is_possible_number": target.is_possible_number,
            "search_variants": list(target.search_variants),
        }

    def _should_skip_by_options(
        self,
        provider: OSINTProvider,
        options: InvestigationOptions,
    ) -> str | None:
        meta = provider.metadata
        if options.offline_only and meta.tier != ProviderTier.OFFLINE:
            return "Skipped (--offline-only mode)"
        if options.free_only and meta.tier in {
            ProviderTier.FREEMIUM,
            ProviderTier.PAID,
            ProviderTier.SESSION,
        }:
            return f"Skipped (--free-only mode; provider tier={meta.tier.value})"
        if not options.include_dorks and meta.provider_id in DORK_PROVIDER_IDS:
            return "Skipped (--no-dorks mode)"
        return None

    async def _run_provider(
        self,
        provider: OSINTProvider,
        target: Target,
        context: ExecutionContext,
        options: InvestigationOptions,
        sink: EventSinkPort | None,
    ) -> ProviderResult:
        meta = provider.metadata
        skip_reason = self._should_skip_by_options(provider, options)
        if skip_reason is not None:
            result = ProviderResult(
                provider_id=meta.provider_id,
                display_name=meta.display_name,
                tier=meta.tier,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                confidence=ConfidenceLevel.LOW,
                notes=(skip_reason,),
            )
            self._emit(
                sink,
                InvestigationEvent(
                    event_type="provider_completed",
                    provider_id=meta.provider_id,
                    status=result.status,
                    message=f"{meta.display_name}: {skip_reason}",
                ),
            )
            return result

        if not provider.is_available(self._settings):
            missing = ", ".join(meta.required_env_vars) if meta.required_env_vars else "dependency"
            note = f"Not configured ({missing})"
            result = ProviderResult(
                provider_id=meta.provider_id,
                display_name=meta.display_name,
                tier=meta.tier,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                confidence=ConfidenceLevel.LOW,
                notes=(note,),
            )
            self._emit(
                sink,
                InvestigationEvent(
                    event_type="provider_completed",
                    provider_id=meta.provider_id,
                    status=result.status,
                    message=f"{meta.display_name}: {note}",
                ),
            )
            return result

        self._emit(
            sink,
            InvestigationEvent(
                event_type="provider_started",
                provider_id=meta.provider_id,
                message=f"Running {meta.display_name} [{meta.tier.value}]...",
            ),
        )
        start = time.perf_counter()
        try:
            result = await asyncio.wait_for(
                provider.collect(target, context),
                timeout=options.provider_timeout_seconds,
            )
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            result = ProviderResult(
                provider_id=meta.provider_id,
                display_name=meta.display_name,
                tier=meta.tier,
                status=ProviderStatus.ERROR,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                error=f"Timed out after {options.provider_timeout_seconds:.1f}s",
            )
        except Exception as exc:
            safe_err = redact_secrets(str(exc))
            logger.exception("Unhandled error in provider %s", meta.provider_id)
            result = ProviderResult(
                provider_id=meta.provider_id,
                display_name=meta.display_name,
                tier=meta.tier,
                status=ProviderStatus.ERROR,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                error=safe_err,
            )

        self._emit(
            sink,
            InvestigationEvent(
                event_type="provider_completed",
                provider_id=meta.provider_id,
                status=result.status,
                findings_count=len(result.findings),
                message=(
                    f"{meta.display_name}: {result.status.value.upper()} "
                    f"({len(result.findings)} finding(s), {result.latency_ms:.0f} ms)"
                ),
            ),
        )
        return result

    async def investigate(
        self,
        target: Target,
        *,
        options: InvestigationOptions | None = None,
        sink: EventSinkPort | None = None,
        save_reports: bool = True,
        output_base_dir: Path | None = None,
    ) -> tuple[InvestigationReport, Path | None]:
        """Run full multi-phase OSINT investigation for an EmailTarget or PhoneTarget."""
        active_options = options or InvestigationOptions(
            provider_timeout_seconds=self._settings.provider_timeout_seconds,
            max_concurrency=self._settings.max_concurrency,
        )
        started_at = datetime.now(UTC)

        self._emit(
            sink,
            InvestigationEvent(
                event_type="investigation_started",
                message=f"Starting {target.target_type.value.upper()} investigation: {target.display_value}",
                payload={"target": target.display_value, "type": target.target_type.value},
            ),
        )

        search_backend = self._search_backend if active_options.include_dorks else None
        base_context = ExecutionContext(
            http_client=self._http_client,
            settings=self._settings,
            search_backend=search_backend,
            phone_parser=self._phone_parser,
            use_cache=active_options.use_cache,
        )

        primary_providers = list(
            self._registry.get_for_target(target.target_type, include_pivot=False)
        )
        collected_results: list[ProviderResult] = []

        # Phase 0b (Email): run DNS/MX first when online so custom Google Workspace domains
        # unlock Google Calendar and Workspace-aware checks in Phase 1.
        if isinstance(target, EmailTarget) and not active_options.offline_only:
            dns_provider = next(
                (p for p in primary_providers if p.metadata.provider_id == "email_dns_mx"),
                None,
            )
            if dns_provider is not None:
                primary_providers = [
                    p for p in primary_providers if p.metadata.provider_id != "email_dns_mx"
                ]
                dns_res = await self._run_provider(
                    dns_provider, target, base_context, active_options, sink
                )
                collected_results.append(dns_res)
                if dns_res.raw_data.get("uses_google_workspace"):
                    target = target.with_google_workspace(True)

        # Phase 1: run all primary providers concurrently with error isolation
        semaphore = asyncio.Semaphore(max(1, active_options.max_concurrency))

        async def _bounded_run(prov: OSINTProvider) -> ProviderResult:
            async with semaphore:
                return await self._run_provider(prov, target, base_context, active_options, sink)

        phase1_tasks = [_bounded_run(prov) for prov in primary_providers]
        phase1_raw = await asyncio.gather(*phase1_tasks, return_exceptions=True)

        for prov, item in zip(primary_providers, phase1_raw, strict=True):
            if isinstance(item, asyncio.CancelledError):
                raise item
            if isinstance(item, BaseException):
                collected_results.append(
                    ProviderResult(
                        provider_id=prov.metadata.provider_id,
                        display_name=prov.metadata.display_name,
                        tier=prov.metadata.tier,
                        status=ProviderStatus.ERROR,
                        error=redact_secrets(str(item)),
                    )
                )
            else:
                collected_results.append(item)

        # Intermediate correlation to collect corroborated pivot usernames
        preliminary_profile = self._correlation.correlate(collected_results)

        # Phase 2: controlled username pivoting (enabled by default for non-generic Gmail local-parts
        # and corroborated handles unless --offline-only or --no-pivot is passed)
        pivot_providers = self._registry.get_pivot_providers(target.target_type)
        if pivot_providers and active_options.enable_pivot and not active_options.offline_only:
            pivot_context = ExecutionContext(
                http_client=self._http_client,
                settings=self._settings,
                search_backend=search_backend,
                phone_parser=self._phone_parser,
                use_cache=active_options.use_cache,
                pivot_usernames=preliminary_profile.pivot_candidates,
            )
            pivot_tasks = [
                self._run_provider(prov, target, pivot_context, active_options, sink)
                for prov in pivot_providers
            ]
            pivot_raw = await asyncio.gather(*pivot_tasks, return_exceptions=True)
            for prov, item in zip(pivot_providers, pivot_raw, strict=True):
                if isinstance(item, asyncio.CancelledError):
                    raise item
                if isinstance(item, BaseException):
                    collected_results.append(
                        ProviderResult(
                            provider_id=prov.metadata.provider_id,
                            display_name=prov.metadata.display_name,
                            tier=prov.metadata.tier,
                            status=ProviderStatus.ERROR,
                            error=redact_secrets(str(item)),
                        )
                    )
                else:
                    collected_results.append(item)
        elif pivot_providers:
            reason = (
                "Skipped (--offline-only mode)"
                if active_options.offline_only
                else "Skipped (--no-pivot mode)"
            )
            for prov in pivot_providers:
                collected_results.append(
                    ProviderResult(
                        provider_id=prov.metadata.provider_id,
                        display_name=prov.metadata.display_name,
                        tier=prov.metadata.tier,
                        status=ProviderStatus.SKIPPED_NO_CONFIG,
                        confidence=ConfidenceLevel.LOW,
                        notes=(reason,),
                    )
                )

        final_profile = self._correlation.correlate(collected_results)
        completed_at = datetime.now(UTC)

        report = InvestigationReport(
            target=target.display_value,
            target_type=target.target_type,
            target_metadata=self._target_metadata(target),
            provider_results=tuple(collected_results),
            correlated=final_profile,
            options=active_options,
            started_at=started_at,
            completed_at=completed_at,
        )

        output_dir: Path | None = None
        if save_reports and self._exporters:
            output_dir = self._export_report(report, output_base_dir or self._settings.results_dir)

        self._emit(
            sink,
            InvestigationEvent(
                event_type="investigation_finished",
                findings_count=report.total_findings,
                message=(
                    f"Completed in {report.duration_seconds:.2f}s — "
                    f"{report.total_findings} total finding(s)"
                ),
                payload={"output_dir": str(output_dir) if output_dir else ""},
            ),
        )
        return report, output_dir

    def _export_report(self, report: InvestigationReport, base_dir: Path) -> Path:
        timestamp = report.started_at.strftime("%Y-%m-%d_%H-%M-%S")
        folder_name = f"{sanitize_folder_name(report.target)}_{timestamp}"
        output_dir = base_dir / folder_name
        output_dir.mkdir(parents=True, exist_ok=True)
        for exporter in self._exporters:
            exporter.export(report, output_dir)
        return output_dir


__all__ = ["DORK_PROVIDER_IDS", "InvestigationOrchestrator"]
