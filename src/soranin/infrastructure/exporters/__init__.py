"""Unified report exporters package."""

from soranin.domain.ports import ReportExporterPort
from soranin.infrastructure.exporters.csv_exporter import CsvReportExporter
from soranin.infrastructure.exporters.json_exporter import JsonReportExporter
from soranin.infrastructure.exporters.markdown_exporter import MarkdownReportExporter
from soranin.infrastructure.exporters.text_exporter import TextReportExporter


def default_exporters() -> tuple[ReportExporterPort, ...]:
    """Return the standard suite of Soranin report exporters."""
    return (
        JsonReportExporter(),
        CsvReportExporter(),
        TextReportExporter(),
        MarkdownReportExporter(),
    )


__all__ = [
    "CsvReportExporter",
    "JsonReportExporter",
    "MarkdownReportExporter",
    "TextReportExporter",
    "default_exporters",
]
