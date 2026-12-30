"""JSON report exporter writing schema v2.0 InvestigationReport."""

from __future__ import annotations

import json
from pathlib import Path

from soranin.domain.models import InvestigationReport


class JsonReportExporter:
    """Exports the complete normalized InvestigationReport to report.json."""

    @property
    def filename(self) -> str:
        return "report.json"

    def export(self, report: InvestigationReport, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / self.filename
        path.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return path


__all__ = ["JsonReportExporter"]
