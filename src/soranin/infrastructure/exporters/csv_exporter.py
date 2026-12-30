"""Unified CSV report exporter for both email and phone investigations."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from soranin.domain.models import InvestigationReport


class CsvReportExporter:
    """Flattens all provider results and findings into a consistent report.csv."""

    HEADERS: tuple[str, ...] = (
        "Provider",
        "Tier",
        "Status",
        "Category",
        "Confidence",
        "Label",
        "Primary Value",
        "Details",
        "Caveat",
    )

    @property
    def filename(self) -> str:
        return "report.csv"

    def export(self, report: InvestigationReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / self.filename
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(self.HEADERS)

            for result in report.provider_results:
                if not result.findings:
                    detail = result.error or "; ".join(result.notes) or ""
                    writer.writerow(
                        [
                            result.display_name,
                            result.tier.value,
                            result.status.value,
                            "",
                            result.confidence.value,
                            "Provider Status",
                            result.status.value.upper(),
                            detail,
                            "",
                        ]
                    )
                    continue

                for finding in result.findings:
                    details_str = (
                        json.dumps(finding.details, ensure_ascii=False) if finding.details else ""
                    )
                    writer.writerow(
                        [
                            result.display_name,
                            result.tier.value,
                            result.status.value,
                            finding.category.value,
                            finding.confidence.value,
                            finding.label,
                            finding.value,
                            details_str,
                            finding.caveat or "",
                        ]
                    )
        return path


__all__ = ["CsvReportExporter"]
