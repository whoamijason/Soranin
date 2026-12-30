"""Unit tests for ProviderRegistry, CorrelationEngine, and InvestigationOrchestrator."""

from __future__ import annotations

import asyncio
from typing import Any

from tests.conftest import FakeHttpClient

from soranin.application.correlation import CorrelationEngine
from soranin.application.orchestrator import InvestigationOrchestrator
from soranin.application.registry import ProviderRegistry
from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import (
    Finding,
    InvestigationOptions,
    ProviderMetadata,
    ProviderResult,
)
from soranin.domain.ports import ExecutionContext, InvestigationEvent, SettingsPort
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.config.settings import Settings


class _InMemoryProvider:
    def __init__(
        self,
        metadata: ProviderMetadata,
        *,
        available: bool = True,
        findings: tuple[Finding, ...] = (),
        pivots: tuple[str, ...] = (),
        raw_data: dict[str, Any] | None = None,
        delay: float = 0.0,
        raise_error: Exception | None = None,
    ) -> None:
        self.metadata = metadata
        self._available = available
        self._findings = findings
        self._pivots = pivots
        self._raw_data = raw_data or {}
        self._delay = delay
        self._raise_error = raise_error
        self.seen_contexts: list[ExecutionContext] = []
        self.seen_targets: list[Target] = []

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return self._available

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        self.seen_targets.append(target)
        self.seen_contexts.append(context)
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._raise_error:
            raise self._raise_error
        return ProviderResult(
            provider_id=self.metadata.provider_id,
            display_name=self.metadata.display_name,
            tier=self.metadata.tier,
            status=ProviderStatus.FOUND if self._findings else ProviderStatus.NOT_FOUND,
            findings=self._findings,
            pivot_candidates=self._pivots,
            raw_data=self._raw_data,
        )


class _RecordingSink:
    def __init__(self) -> None:
        self.events: list[InvestigationEvent] = []

    def emit(self, event: InvestigationEvent) -> None:
        self.events.append(event)


async def test_orchestrator_parallel_isolation_workspace_enrichment_and_pivot(
    base_settings: Settings,
) -> None:
    registry = ProviderRegistry()
    dns_prov = _InMemoryProvider(
        ProviderMetadata("email_dns_mx", "DNS", TargetType.EMAIL, ProviderTier.FREE, "dns"),
        findings=(
            Finding(
                FindingCategory.DNS_INFRA,
                "MX",
                "aspmx.l.google.com",
                ConfidenceLevel.HIGH,
                "email_dns_mx",
            ),
        ),
        raw_data={"uses_google_workspace": True},
    )
    grav_prov = _InMemoryProvider(
        ProviderMetadata("email_gravatar", "Gravatar", TargetType.EMAIL, ProviderTier.FREE, "grav"),
        findings=(
            Finding(
                FindingCategory.IDENTITY, "Name", "Alice", ConfidenceLevel.HIGH, "email_gravatar"
            ),
            Finding(
                FindingCategory.AVATAR,
                "Photo",
                "https://img/a.png",
                ConfidenceLevel.HIGH,
                "email_gravatar",
            ),
        ),
        pivots=("alice_dev",),
    )
    broken_prov = _InMemoryProvider(
        ProviderMetadata("email_broken", "Broken", TargetType.EMAIL, ProviderTier.FREE, "broken"),
        raise_error=RuntimeError("boom api_key=SECRET99"),
    )
    slow_prov = _InMemoryProvider(
        ProviderMetadata("email_slow", "Slow", TargetType.EMAIL, ProviderTier.FREE, "slow"),
        delay=2.0,
    )
    paid_prov = _InMemoryProvider(
        ProviderMetadata(
            "email_paid",
            "Paid",
            TargetType.EMAIL,
            ProviderTier.PAID,
            "paid",
            required_env_vars=("HIBP_API_KEY",),
        ),
        available=False,
    )
    pivot_prov = _InMemoryProvider(
        ProviderMetadata(
            "email_username_pivot",
            "Pivot",
            TargetType.EMAIL,
            ProviderTier.FREE,
            "pivot",
            is_pivot_provider=True,
        ),
        findings=(
            Finding(
                FindingCategory.USERNAME_PIVOT,
                "GitHub",
                "https://github.com/alice_dev",
                ConfidenceLevel.MEDIUM,
                "email_username_pivot",
            ),
        ),
    )

    for prov in (dns_prov, grav_prov, broken_prov, slow_prov, paid_prov, pivot_prov):
        registry.register(prov)

    orchestrator = InvestigationOrchestrator(
        registry=registry,
        http_client=FakeHttpClient(),
        settings=base_settings,
        correlation=CorrelationEngine(),
    )
    sink = _RecordingSink()
    target = orchestrator.prepare_email("alice@acme.org")

    report, out_dir = await orchestrator.investigate(
        target,
        options=InvestigationOptions(provider_timeout_seconds=0.15, enable_pivot=True),
        sink=sink,
        save_reports=False,
    )

    assert out_dir is None
    assert report.target_metadata["is_google_workspace"] is True
    # Gravatar received workspace-enriched EmailTarget
    assert isinstance(grav_prov.seen_targets[0], EmailTarget)
    assert grav_prov.seen_targets[0].is_google_workspace is True
    # Phase-2 pivot received corroborated username from Gravatar
    assert "alice_dev" in pivot_prov.seen_contexts[0].pivot_usernames

    by_id = {r.provider_id: r for r in report.provider_results}
    assert by_id["email_broken"].status == ProviderStatus.ERROR
    assert "SECRET99" not in (by_id["email_broken"].error or "")
    assert by_id["email_slow"].status == ProviderStatus.ERROR
    assert "Timed out" in (by_id["email_slow"].error or "")
    assert by_id["email_paid"].status == ProviderStatus.SKIPPED_NO_CONFIG
    assert by_id["email_username_pivot"].status == ProviderStatus.FOUND
    assert report.correlated.identities == ("Alice",)
    assert any(e.event_type == "investigation_finished" for e in sink.events)


async def test_orchestrator_respects_free_only_and_offline_only_modes(
    base_settings: Settings,
) -> None:
    registry = ProviderRegistry()
    registry.register(
        _InMemoryProvider(
            ProviderMetadata(
                "phone_offline", "Offline", TargetType.PHONE, ProviderTier.OFFLINE, "off"
            ),
            findings=(
                Finding(
                    FindingCategory.TELECOM, "Line", "MOBILE", ConfidenceLevel.HIGH, "phone_offline"
                ),
            ),
        )
    )
    registry.register(
        _InMemoryProvider(
            ProviderMetadata("phone_free", "Free", TargetType.PHONE, ProviderTier.FREE, "free"),
            findings=(
                Finding(
                    FindingCategory.ACCOUNT,
                    "Telegram",
                    "https://t.me/x",
                    ConfidenceLevel.HIGH,
                    "phone_free",
                ),
            ),
        )
    )
    registry.register(
        _InMemoryProvider(
            ProviderMetadata(
                "phone_freemium", "Freemium", TargetType.PHONE, ProviderTier.FREEMIUM, "fm"
            ),
            findings=(
                Finding(
                    FindingCategory.TELECOM,
                    "Carrier",
                    "Movistar",
                    ConfidenceLevel.HIGH,
                    "phone_freemium",
                ),
            ),
        )
    )

    orchestrator = InvestigationOrchestrator(
        registry=registry,
        http_client=FakeHttpClient(),
        settings=base_settings,
    )
    target = orchestrator.prepare_phone("+34666777888")

    offline_report, _ = await orchestrator.investigate(
        target,
        options=InvestigationOptions(offline_only=True),
        save_reports=False,
    )
    offline_map = {r.provider_id: r.status for r in offline_report.provider_results}
    assert offline_map["phone_offline"] == ProviderStatus.FOUND
    assert offline_map["phone_free"] == ProviderStatus.SKIPPED_NO_CONFIG
    assert offline_map["phone_freemium"] == ProviderStatus.SKIPPED_NO_CONFIG

    free_report, _ = await orchestrator.investigate(
        target,
        options=InvestigationOptions(free_only=True),
        save_reports=False,
    )
    free_map = {r.provider_id: r.status for r in free_report.provider_results}
    assert free_map["phone_offline"] == ProviderStatus.FOUND
    assert free_map["phone_free"] == ProviderStatus.FOUND
    assert free_map["phone_freemium"] == ProviderStatus.SKIPPED_NO_CONFIG


def test_correlation_engine_deduplicates_across_providers() -> None:
    r1 = ProviderResult(
        provider_id="p1",
        display_name="P1",
        tier=ProviderTier.FREE,
        status=ProviderStatus.FOUND,
        findings=(
            Finding(FindingCategory.IDENTITY, "Name", "Jane Doe", ConfidenceLevel.HIGH, "p1"),
            Finding(
                FindingCategory.BREACH,
                "Breach",
                "Adobe",
                ConfidenceLevel.HIGH,
                "p1",
                details={"breach_name": "Adobe"},
            ),
            Finding(
                FindingCategory.RECOVERY_HINT, "Hint", "j***@gmail.com", ConfidenceLevel.HIGH, "p1"
            ),
            Finding(
                FindingCategory.MANUAL_LINK, "WA", "https://wa.me/34666", ConfidenceLevel.LOW, "p1"
            ),
        ),
        pivot_candidates=("jdoe",),
    )
    r2 = ProviderResult(
        provider_id="p2",
        display_name="P2",
        tier=ProviderTier.FREE,
        status=ProviderStatus.FOUND,
        findings=(
            Finding(FindingCategory.IDENTITY, "Name", "jane doe", ConfidenceLevel.HIGH, "p2"),
            Finding(
                FindingCategory.BREACH,
                "Breach",
                "Adobe (2013)",
                ConfidenceLevel.HIGH,
                "p2",
                details={"breach_name": "adobe"},
            ),
            Finding(
                FindingCategory.USERNAME_PIVOT,
                "Possible GitHub Profile (@jdoe)",
                "https://github.com/jdoe/",
                ConfidenceLevel.MEDIUM,
                "email_username_pivot",
            ),
            Finding(
                FindingCategory.ACCOUNT,
                "GitHub Account (Email Search)",
                "https://github.com/jdoe",
                ConfidenceLevel.HIGH,
                "email_github",
            ),
        ),
        pivot_candidates=("JDOE",),
    )
    profile = CorrelationEngine().correlate((r1, r2))
    assert profile.identities == ("Jane Doe",)
    assert len(profile.breaches) == 1
    assert profile.pivot_candidates == ("jdoe",)
    assert len(profile.recovery_hints) == 1
    assert len(profile.manual_links) == 1
    assert len(profile.accounts) == 1
    assert profile.accounts[0]["confidence"] == "high"
    assert profile.accounts[0]["source"] == "email_github"
    assert profile.status_summary["found"] == 2
