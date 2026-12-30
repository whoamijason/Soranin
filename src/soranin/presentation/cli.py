"""Headless CLI entrypoint for Soranin OSINT Framework."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from soranin.bootstrap import SoraninAppContainer, create_container
from soranin.domain.models import InvestigationOptions
from soranin.domain.targets import Target
from soranin.presentation.events import (
    ConsoleEventSink,
    NullEventSink,
    format_provider_status_table,
    format_report_summary,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soranin",
        description="Soranin OSINT Framework — Email (Gmail-focused) and Phone investigations",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    subparsers = parser.add_subparsers(dest="command")

    def _add_common_flags(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--offline-only",
            action="store_true",
            help="Run only local offline providers (zero network calls).",
        )
        sub.add_argument(
            "--free-only",
            action="store_true",
            help="Run only offline and free zero-key providers (skip freemium/paid APIs).",
        )
        sub.add_argument(
            "--no-dorks",
            action="store_true",
            help="Skip web search dorks and crowdsourced search queries.",
        )
        sub.add_argument(
            "--no-pivot",
            action="store_true",
            help="Disable phase-2 username pivoting.",
        )
        sub.add_argument(
            "--no-cache",
            action="store_true",
            help="Bypass local SQLite TTL cache for this run.",
        )
        sub.add_argument(
            "--no-save",
            action="store_true",
            help="Do not write report files to disk.",
        )
        sub.add_argument(
            "--json-stdout",
            action="store_true",
            help="Print normalized JSON report to stdout (suppresses progress banners).",
        )
        sub.add_argument(
            "--output-dir",
            type=Path,
            default=None,
            help="Custom base directory for generated reports (defaults to Results/).",
        )
        sub.add_argument(
            "--timeout",
            type=float,
            default=None,
            help="Per-provider timeout in seconds.",
        )

    email_cmd = subparsers.add_parser("email", help="Investigate an email / Gmail address")
    email_cmd.add_argument("target", help="Email address to investigate")
    _add_common_flags(email_cmd)

    phone_cmd = subparsers.add_parser("phone", help="Investigate a phone number (E.164)")
    phone_cmd.add_argument("target", help="Phone number (e.g. +34666777888)")
    _add_common_flags(phone_cmd)

    subparsers.add_parser("providers", help="Show registered OSINT providers and config status")
    return parser


async def _run_cli_async(
    args: argparse.Namespace,
    container: SoraninAppContainer,
) -> int:
    try:
        if args.command == "providers":
            items = container.registry.inspect_availability(container.settings)
            backends = container.search_backend.available_backends(container.settings)
            sys.stdout.write(
                format_provider_status_table(items, backends, len(container.settings.proxies))
            )
            return 0

        options = InvestigationOptions(
            offline_only=bool(args.offline_only),
            free_only=bool(args.free_only),
            include_dorks=not bool(args.no_dorks),
            enable_pivot=not bool(args.no_pivot),
            use_cache=not bool(args.no_cache),
            provider_timeout_seconds=(
                args.timeout
                if args.timeout is not None
                else container.settings.provider_timeout_seconds
            ),
            max_concurrency=container.settings.max_concurrency,
        )

        try:
            target: Target
            if args.command == "email":
                target = container.orchestrator.prepare_email(args.target)
            elif args.command == "phone":
                target = container.orchestrator.prepare_phone(args.target)
            else:
                sys.stderr.write("[!] Unknown command. Use --help for usage.\n")
                return 2
        except ValueError as exc:
            sys.stderr.write(f"[!] Validation error: {exc}\n")
            return 2

        sink = NullEventSink() if args.json_stdout else ConsoleEventSink(sys.stdout)
        report, _ = await container.orchestrator.investigate(
            target,
            options=options,
            sink=sink,
            save_reports=not bool(args.no_save),
            output_base_dir=args.output_dir,
        )

        if args.json_stdout:
            sys.stdout.write(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write(format_report_summary(report))
        return 0
    finally:
        await container.close()


def main(
    argv: Sequence[str] | None = None,
    *,
    container: SoraninAppContainer | None = None,
) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    if not args.command:
        parser.print_help()
        return 0

    app_container = container or create_container()
    try:
        return asyncio.run(_run_cli_async(args, app_container))
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] Investigation interrupted by user.\n")
        return 130


__all__ = ["build_parser", "main"]
