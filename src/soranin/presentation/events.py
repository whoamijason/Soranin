"""Console event sinks and terminal report formatting (no sys.stdout monkey-patching)."""

from __future__ import annotations

import sys
from typing import TextIO

from soranin.application.registry import ProviderAvailability
from soranin.domain.enums import ProviderStatus
from soranin.domain.models import InvestigationReport
from soranin.domain.ports import InvestigationEvent

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"


class NullEventSink:
    """No-op event sink used in silent / JSON-stdout / test runs."""

    def emit(self, event: InvestigationEvent) -> None:
        del event


class ConsoleEventSink:
    """Prints clean, colorized real-time progress updates to a text stream."""

    def __init__(self, stream: TextIO | None = None, *, use_color: bool = True) -> None:
        self._stream = stream or sys.stdout
        self._use_color = use_color

    def _c(self, code: str, text: str) -> str:
        if not self._use_color:
            return text
        return f"{code}{text}{RESET}"

    def _status_badge(self, status: ProviderStatus | None) -> str:
        if status == ProviderStatus.FOUND:
            return self._c(GREEN, "[FOUND]")
        if status == ProviderStatus.NOT_FOUND:
            return self._c(DIM, "[MISS] ")
        if status == ProviderStatus.RATE_LIMITED:
            return self._c(YELLOW, "[LIMIT]")
        if status == ProviderStatus.MANUAL_CHECK:
            return self._c(CYAN, "[CHECK]")
        if status == ProviderStatus.SKIPPED_NO_CONFIG:
            return self._c(DIM, "[SKIP] ")
        if status == ProviderStatus.ERROR:
            return self._c(RED, "[ERROR]")
        return self._c(CYAN, "[INFO] ")

    def emit(self, event: InvestigationEvent) -> None:
        if event.event_type == "investigation_started":
            self._stream.write(self._c(CYAN + BOLD, f"\n{'=' * 66}\n"))
            self._stream.write(self._c(CYAN + BOLD, f"[+] {event.message}\n"))
            self._stream.write(self._c(CYAN + BOLD, f"{'=' * 66}\n"))
        elif event.event_type == "provider_started":
            self._stream.write(self._c(DIM, f"  [*] {event.message}\n"))
        elif event.event_type == "provider_completed":
            badge = self._status_badge(event.status)
            self._stream.write(f"  {badge} {event.message}\n")
        elif event.event_type == "investigation_finished":
            self._stream.write(self._c(GREEN + BOLD, f"\n[+] {event.message}\n"))
            out_dir = event.payload.get("output_dir")
            if out_dir:
                self._stream.write(self._c(CYAN, f"[+] Reports saved to: {out_dir}\n"))
                self._stream.write(
                    self._c(DIM, "    Files: report.json, report.csv, report.txt, report.md\n")
                )
        self._stream.flush()


def format_report_summary(report: InvestigationReport) -> str:
    """Render a concise terminal summary of correlated intelligence and key findings."""
    lines: list[str] = [
        "",
        "-" * 66,
        f"CORRELATED SUMMARY: {report.target} ({report.target_type.value})",
        "-" * 66,
    ]
    corr = report.correlated
    if corr.identities:
        lines.append(f"  Identities:      {', '.join(corr.identities[:6])}")
    if corr.usernames:
        lines.append(f"  Usernames:       {', '.join(corr.usernames[:8])}")
    if corr.locations:
        lines.append(f"  Locations/TZ:    {', '.join(corr.locations[:6])}")
    if corr.telecom:
        for label, info in list(corr.telecom.items())[:6]:
            lines.append(f"  {label}: {info['value']}")
    if corr.dns_infra:
        for label, info in list(corr.dns_infra.items())[:4]:
            lines.append(f"  {label}: {info['value']}")
    if corr.breaches:
        lines.append(f"  Breaches:        {len(corr.breaches)} unique breach(es)")
    if corr.infostealers:
        lines.append(f"  Infostealers:    {len(corr.infostealers)} stealer log(s)")
    if corr.recovery_hints:
        lines.append(f"  Recovery Hints:  {len(corr.recovery_hints)} hint(s)")
    if corr.accounts:
        lines.append(f"  Accounts/Pivots: {len(corr.accounts)} item(s)")
    if corr.web_mentions:
        lines.append(f"  Web Mentions:    {len(corr.web_mentions)} item(s)")
    if corr.manual_links:
        for link in corr.manual_links:
            lines.append(f"  Manual Check:    {link['label']} -> {link['value']}")

    status_parts = [f"{k}={v}" for k, v in corr.status_summary.items() if v > 0]
    lines.append(f"  Provider Status: {', '.join(status_parts)}")
    lines.append("-" * 66)
    return "\n".join(lines) + "\n"


def format_provider_status_table(
    items: tuple[ProviderAvailability, ...],
    search_backends: tuple[str, ...],
    proxies_count: int,
) -> str:
    """Format a clear overview of active vs. optional providers and backends."""
    lines: list[str] = [
        "",
        "=" * 88,
        "SORANIN PROVIDER & CONFIGURATION STATUS",
        "=" * 88,
        f"Active Search Cascade: {', '.join(search_backends) if search_backends else 'none'}",
        f"Configured Proxies:    {proxies_count}",
        "",
        f"{'TYPE':<6} {'TIER':<9} {'STATUS':<10} {'PROVIDER':<44} {'ENV VARS'}",
        "-" * 88,
    ]
    for item in items:
        meta = item.metadata
        state = "READY" if item.available else "OPTIONAL"
        env_info = (
            ", ".join(meta.required_env_vars) if meta.required_env_vars else "None (zero-key)"
        )
        lines.append(
            f"{meta.target_type.value:<6} {meta.tier.value:<9} {state:<10} "
            f"{meta.display_name[:43]:<44} {env_info}"
        )
    lines.append("=" * 88)
    return "\n".join(lines) + "\n"


__all__ = [
    "ConsoleEventSink",
    "NullEventSink",
    "format_provider_status_table",
    "format_report_summary",
]
