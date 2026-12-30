"""Clean plain-text report exporter (replaces global sys.stdout TeeLogger monkey-patch)."""

from __future__ import annotations

from pathlib import Path

from soranin.domain.models import InvestigationReport


class TextReportExporter:
    """Writes a clean, ANSI-free, human-readable investigation log to report.txt."""

    @property
    def filename(self) -> str:
        return "report.txt"

    def export(self, report: InvestigationReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / self.filename
        lines: list[str] = [
            "=" * 72,
            f"SORANIN OSINT REPORT (v{report.schema_version})",
            "=" * 72,
            f"Target:      {report.target}",
            f"Type:        {report.target_type.value}",
            f"Date (UTC):  {report.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Duration:    {report.duration_seconds:.2f}s",
            f"Findings:    {report.total_findings}",
            "",
            "--- TARGET METADATA ---",
        ]
        for key, value in report.target_metadata.items():
            lines.append(f"  {key}: {value}")

        lines.append("")
        lines.append("--- PROVIDER STATUS SUMMARY ---")
        for res in report.provider_results:
            cache_tag = " [CACHE]" if res.from_cache else ""
            err_tag = f" | error: {res.error}" if res.error else ""
            lines.append(
                f"  - [{res.status.value.upper():<17}] {res.display_name} "
                f"({res.tier.value}) | findings={len(res.findings)} | {res.latency_ms:.0f}ms{cache_tag}{err_tag}"
            )

        lines.append("")
        lines.append("--- CORRELATED PROFILE ---")
        corr = report.correlated
        if corr.identities:
            lines.append(f"  Identities:      {', '.join(corr.identities)}")
        if corr.usernames:
            lines.append(f"  Usernames:       {', '.join(corr.usernames)}")
        if corr.locations:
            lines.append(f"  Locations:       {', '.join(corr.locations)}")
        if corr.avatars:
            lines.append(f"  Avatars:         {len(corr.avatars)} discovered")
        if corr.breaches:
            lines.append(f"  Breaches:        {len(corr.breaches)} record(s)")
        if corr.infostealers:
            lines.append(f"  Infostealers:    {len(corr.infostealers)} record(s)")
        if corr.recovery_hints:
            lines.append(f"  Recovery Hints:  {len(corr.recovery_hints)} hint(s)")
        if corr.accounts:
            lines.append(f"  Accounts/Pivots: {len(corr.accounts)} item(s)")
        if corr.web_mentions:
            lines.append(f"  Web Mentions:    {len(corr.web_mentions)} item(s)")

        lines.append("")
        lines.append("--- DETAILED FINDINGS ---")
        for res in report.provider_results:
            lines.append(f"\n[*] {res.display_name} [{res.status.value.upper()}]")
            for note in res.notes:
                lines.append(f"    Note: {note}")
            if res.error:
                lines.append(f"    Error: {res.error}")
            for finding in res.findings:
                lines.append(
                    f"    + [{finding.confidence.value.upper()}] {finding.label}: {finding.value}"
                )
                if finding.caveat:
                    lines.append(f"      Caveat: {finding.caveat}")

        lines.append("")
        lines.append("=" * 72)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path


__all__ = ["TextReportExporter"]
