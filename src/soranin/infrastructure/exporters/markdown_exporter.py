"""Executive Markdown report exporter for Soranin investigations."""

from __future__ import annotations

from pathlib import Path

from soranin.domain.models import InvestigationReport


class MarkdownReportExporter:
    """Exports an executive Markdown summary with provider matrix and correlated profile."""

    @property
    def filename(self) -> str:
        return "report.md"

    def export(self, report: InvestigationReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / self.filename

        lines: list[str] = [
            f"# Soranin OSINT Report — `{report.target}`",
            "",
            f"- **Type:** `{report.target_type.value}`",
            f"- **Date (UTC):** {report.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"- **Duration:** {report.duration_seconds:.2f}s",
            f"- **Total Findings:** {report.total_findings}",
            f"- **Schema:** `v{report.schema_version}`",
            "",
            "## Provider Execution Matrix",
            "",
            "| Provider | Tier | Status | Findings | Latency | Cache | Notes / Error |",
            "| :--- | :--- | :--- | ---: | ---: | :---: | :--- |",
        ]

        for res in report.provider_results:
            note = res.error or "; ".join(res.notes) or "—"
            note_escaped = note.replace("|", "\\|")
            cache_flag = "Yes" if res.from_cache else "No"
            lines.append(
                f"| {res.display_name} | `{res.tier.value}` | `{res.status.value.upper()}` "
                f"| {len(res.findings)} | {res.latency_ms:.0f} ms | {cache_flag} | {note_escaped} |"
            )

        corr = report.correlated
        lines.extend(["", "## Correlated Profile", ""])
        if corr.identities:
            lines.append(f"- **Identities:** {', '.join(corr.identities)}")
        if corr.usernames:
            lines.append(
                f"- **Usernames / Handles:** {', '.join(f'`{u}`' for u in corr.usernames)}"
            )
        if corr.locations:
            lines.append(f"- **Locations / Timezones:** {', '.join(corr.locations)}")
        if corr.breaches:
            lines.append(f"- **Data Breaches:** {len(corr.breaches)} unique breach(es)")
        if corr.infostealers:
            lines.append(f"- **Infostealer Logs:** {len(corr.infostealers)} record(s)")
        if corr.recovery_hints:
            lines.append(f"- **Recovery Hints:** {len(corr.recovery_hints)} hint(s)")
        if corr.manual_links:
            for item in corr.manual_links:
                lines.append(f"- **Manual Check ({item['label']}):** {item['value']}")

        lines.extend(["", "## Detailed Findings", ""])
        for res in report.provider_results:
            if not res.findings:
                continue
            lines.append(f"### {res.display_name} (`{res.status.value.upper()}`)")
            lines.append("")
            for finding in res.findings:
                caveat_suffix = f" *(Caveat: {finding.caveat})*" if finding.caveat else ""
                lines.append(
                    f"- **[{finding.confidence.value.upper()}] {finding.label}:** "
                    f"`{finding.value}`{caveat_suffix}"
                )
            lines.append("")

        path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        return path


__all__ = ["MarkdownReportExporter"]
