"""Ignorant phone account presence provider (fixed calling code, national number & proxies).

Audit summary:
- Tier: FREE (local library checking social/service registration via phone number).
- Signals: `exists=True` -> FOUND; `rateLimit=True` tracked explicitly.
- Fixes vs legacy: passes numeric calling_code (e.g. '34') + national_number without prefix
  (extracted offline by libphonenumber), and wires PROXIES_LIST into httpx clients.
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
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.http.trio_bridge import build_httpx_clients, run_trio_isolated
from soranin.infrastructure.providers.base import make_result


class IgnorantProvider:
    """Runs Ignorant in a Trio worker thread using parsed calling code + national number + proxies."""

    metadata = ProviderMetadata(
        provider_id="phone_ignorant",
        display_name="Ignorant (Phone Registrations)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREE,
        description="Checks phone registration across supported platforms using offline country code + proxies.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        try:
            import ignorant.core  # noqa: F401
        except ImportError:
            return False
        return True

    @staticmethod
    async def _execute_ignorant_trio(
        national_number: str,
        calling_code: str,
        proxies: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        from ignorant.core import get_functions, import_submodules, launch_module

        modules = import_submodules("ignorant.modules")
        websites = get_functions(modules)
        clients = build_httpx_clients(proxies, timeout=15.0)
        out: list[dict[str, Any]] = []

        async def _run_site(website: Any, client: Any) -> None:
            try:
                await launch_module(website, national_number, calling_code, client, out)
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
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )

        if not target.calling_code or not target.national_number:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Missing calling_code or national_number from offline phone parser",
            )

        try:
            raw_results = await run_trio_isolated(
                lambda: self._execute_ignorant_trio(
                    target.national_number,
                    target.calling_code,
                    context.settings.proxies,
                ),
                thread_prefix="soranin-ignorant",
            )
        except Exception as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Ignorant execution failed: {redact_secrets(str(exc))}",
            )

        findings: list[Finding] = []
        linked: list[dict[str, Any]] = []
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

            linked.append({"name": name, "domain": domain})
            findings.append(
                Finding(
                    category=FindingCategory.ACCOUNT,
                    label=f"Phone Linked Account ({name})",
                    value=domain or name,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"platform": name, "domain": domain},
                )
            )

        notes: list[str] = []
        if rate_limited_sites:
            notes.append(
                f"{len(rate_limited_sites)} site(s) rate-limited in Ignorant: "
                + ", ".join(rate_limited_sites)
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
                "calling_code": target.calling_code,
                "checked_count": len(raw_results),
                "linked_accounts": linked,
                "rate_limited_sites": rate_limited_sites,
            },
        )


__all__ = ["IgnorantProvider"]
