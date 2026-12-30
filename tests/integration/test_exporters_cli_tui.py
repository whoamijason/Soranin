"""Integration tests for exporters, CLI headless execution, TUI controller, and bootstrap."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from soranin.bootstrap import create_container
from soranin.domain.enums import ProviderStatus
from soranin.domain.models import InvestigationOptions
from soranin.infrastructure.config.settings import Settings
from soranin.presentation.cli import main as cli_main
from soranin.presentation.events import (
    ConsoleEventSink,
    format_provider_status_table,
    format_report_summary,
)
from soranin.presentation.tui.controller import MenuAction, build_main_menu


def test_tui_menu_controller_navigation_bounds() -> None:
    menu = build_main_menu()
    assert menu.current_index == 0
    assert menu.selected_item.action == MenuAction.EMAIL_OSINT
    assert menu.move_up() == 0

    last_idx = len(menu.items) - 1
    for _ in range(last_idx + 3):
        menu.move_down()
    assert menu.current_index == last_idx
    assert menu.selected_item.action == MenuAction.EXIT


async def test_bootstrap_exporters_and_offline_phone_e2e(
    base_settings: Settings,
    tmp_path: Path,
) -> None:
    container = create_container(base_settings)
    try:
        target = container.orchestrator.prepare_phone("+34666777888")
        assert target.country_iso == "ES"
        assert target.calling_code == "34"
        assert target.national_number == "666777888"

        buf = io.StringIO()
        sink = ConsoleEventSink(buf, use_color=False)
        report, out_dir = await container.orchestrator.investigate(
            target,
            options=InvestigationOptions(offline_only=True),
            sink=sink,
            save_reports=True,
            output_base_dir=tmp_path / "Results",
        )
        assert out_dir is not None
        assert (out_dir / "report.json").exists()
        assert (out_dir / "report.csv").exists()
        assert (out_dir / "report.txt").exists()
        assert (out_dir / "report.md").exists()

        parsed_json = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
        assert parsed_json["schema_version"] == "2.0"
        assert parsed_json["target"] == "+34666777888"
        assert parsed_json["target_metadata"]["country_iso"] == "ES"

        with (out_dir / "report.csv").open(encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        assert rows[0][0] == "Provider"
        assert len(rows) > 3

        txt_content = (out_dir / "report.txt").read_text(encoding="utf-8")
        assert "\033[" not in txt_content
        assert "SORANIN OSINT REPORT" in txt_content

        md_content = (out_dir / "report.md").read_text(encoding="utf-8")
        assert "# Soranin OSINT Report" in md_content
        assert "WhatsApp" in md_content

        summary_str = format_report_summary(report)
        assert "+34666777888" in summary_str

        status_table = format_provider_status_table(
            container.registry.inspect_availability(container.settings),
            container.search_backend.available_backends(container.settings),
            len(container.settings.proxies),
        )
        assert "XposedOrNot" in status_table
        assert "libphonenumber" in status_table
    finally:
        await container.close()


def test_cli_providers_and_offline_json_stdout(
    base_settings: Settings,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    container_prov = create_container(base_settings)
    rc_prov = cli_main(["providers"], container=container_prov)
    assert rc_prov == 0
    assert "SORANIN PROVIDER" in capsys.readouterr().out

    container_email = create_container(base_settings)
    rc_email = cli_main(
        [
            "email",
            "j.doe+test@googlemail.com",
            "--offline-only",
            "--json-stdout",
            "--output-dir",
            str(tmp_path),
        ],
        container=container_email,
    )
    assert rc_email == 0
    email_json = json.loads(capsys.readouterr().out)
    assert email_json["target_metadata"]["canonical_email"] == "jdoe@gmail.com"
    assert email_json["target_metadata"]["pivot_username"] == "jdoe"
    email_statuses = {p["provider_id"]: p["status"] for p in email_json["providers"]}
    assert email_statuses["email_offline_analysis"] == ProviderStatus.FOUND.value

    container_phone = create_container(base_settings)
    rc_phone = cli_main(
        ["phone", "+34666777888", "--offline-only", "--json-stdout", "--no-save"],
        container=container_phone,
    )
    assert rc_phone == 0
    phone_json = json.loads(capsys.readouterr().out)
    statuses = {p["provider_id"]: p["status"] for p in phone_json["providers"]}
    assert statuses["phone_libphonenumber"] == ProviderStatus.FOUND.value
    assert statuses["phone_whatsapp_assisted"] == ProviderStatus.MANUAL_CHECK.value

    container_bad = create_container(base_settings)
    rc_bad = cli_main(
        ["email", "not-an-email", "--offline-only", "--no-save"], container=container_bad
    )
    assert rc_bad == 2
