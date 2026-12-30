"""Holehe email account presence provider with full metadata retention and proxy support.

Audit summary:
- Tier: FREE (local library querying ~120 public registration/recovery flows).
- Signals: `exists=True` -> FOUND; `rateLimit=True` tracked explicitly instead of dropped.
- Confidence: HIGH for confirmed accounts; retains `emailRecovery`, `phoneNumber`, and `others`.
- Concurrency: Runs isolated in Trio worker thread via `trio_bridge`.
"""

from __future__ import annotations

import time
from typing import Any

import trio

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, SettingsPort
from soranin.domain.rules import redact_secrets, sanitize_text
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.http.trio_bridge import build_httpx_clients, run_trio_isolated
from soranin.infrastructure.providers.base import make_result


class HoleheProvider:
    """Runs Holehe off the asyncio loop and preserves recovery hints and rate-limit telemetry."""

    metadata = ProviderMetadata(
        provider_id="email_holehe",
        display_name="Holehe (120+ Sites)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Checks email registration across 120+ platforms and preserves recovery metadata.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        try:
            import holehe.core  # noqa: F401
        except ImportError:
            return False
        return True

    @staticmethod
    async def _execute_holehe_trio(email: str, proxies: tuple[str, ...]) -> list[dict[str, Any]]:
        from holehe.core import get_functions, import_submodules, launch_module

        modules = import_submodules("holehe.modules")
        websites = get_functions(modules)
        clients = build_httpx_clients(proxies, timeout=15.0)
        out: list[dict[str, Any]] = []

        async def _run_site(website: Any, client: Any) -> None:
            try:
                await launch_module(website, email, client, out)
            except Exception:
                return

        try:
            async with trio.open_nursery() as nursery:
                for idx, website in enumerate(websites):
                    client = clients[idx % len(clients)]
                    nursery.start_soon(_run_site, website, client)
        finally:
            for client in clients:
                await client.aclose()

        return sorted(out, key=lambda item: str(item.get("name", "")))

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        try:
            raw_results = await run_trio_isolated(
                lambda: self._execute_holehe_trio(target.canonical_email, context.settings.proxies),
                thread_prefix="soranin-holehe",
            )
        except Exception as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Holehe execution failed: {redact_secrets(str(exc))}",
            )

        findings: list[Finding] = []
        linked_accounts: list[dict[str, Any]] = []
        rate_limited_sites: list[str] = []

        for item in raw_results:
            if not isinstance(item, dict):
                continue
            name = sanitize_text(str(item.get("name") or "Unknown"), 60)
            domain = sanitize_text(str(item.get("domain") or ""), 120)
            if item.get("rateLimit"):
                rate_limited_sites.append(name)
            if not item.get("exists"):
                continue

            email_recovery = item.get("emailRecovery")
            phone_number = item.get("phoneNumber")
            others = item.get("others")

            details: dict[str, Any] = {"domain": domain}
            if email_recovery:
                details["email_recovery"] = sanitize_text(str(email_recovery), 120)
            if phone_number:
                details["phone_recovery"] = sanitize_text(str(phone_number), 60)
            if others:
                details["others"] = others

            linked_accounts.append(
                {
                    "name": name,
                    "domain": domain,
                    "emailRecovery": email_recovery,
                    "phoneNumber": phone_number,
                    "others": others,
                }
            )
            findings.append(
                Finding(
                    category=FindingCategory.ACCOUNT,
                    label=f"Account ({name})",
                    value=domain or name,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details=details,
                )
            )
            if email_recovery:
                findings.append(
                    Finding(
                        category=FindingCategory.RECOVERY_HINT,
                        label=f"Recovery Email Hint ({name})",
                        value=sanitize_text(str(email_recovery), 120),
                        confidence=ConfidenceLevel.HIGH,
                        source=self.metadata.provider_id,
                        details={"platform": name},
                    )
                )
            if phone_number:
                findings.append(
                    Finding(
                        category=FindingCategory.RECOVERY_HINT,
                        label=f"Recovery Phone Hint ({name})",
                        value=sanitize_text(str(phone_number), 60),
                        confidence=ConfidenceLevel.HIGH,
                        source=self.metadata.provider_id,
                        details={"platform": name},
                    )
                )

        notes: list[str] = []
        if rate_limited_sites:
            notes.append(
                f"{len(rate_limited_sites)} site(s) rate-limited during Holehe scan: "
                + ", ".join(rate_limited_sites[:10])
            )

        if findings:
            status = ProviderStatus.FOUND
        elif rate_limited_sites and len(rate_limited_sites) >= max(1, len(raw_results) // 2):
            status = ProviderStatus.RATE_LIMITED
        else:
            status = ProviderStatus.NOT_FOUND

        return make_result(
            self.metadata,
            status=status,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            notes=notes,
            raw_data={
                "checked_count": len(raw_results),
                "linked_accounts": linked_accounts,
                "rate_limited_count": len(rate_limited_sites),
                "rate_limited_sites": rate_limited_sites,
            },
        )


__all__ = ["HoleheProvider"]
