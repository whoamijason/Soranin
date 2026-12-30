"""
main.py
Thin Composition Root for Soranin OSINT Framework.
- Run with no arguments to launch the interactive curses TUI.
- Run with subcommands (`email`, `phone`, `providers`, `--help`) for headless CLI mode.
"""

from __future__ import annotations

import sys

from soranin.presentation.cli import main as cli_main
from soranin.presentation.tui.curses_view import run_tui


def main() -> int:
    if len(sys.argv) > 1:
        return cli_main(sys.argv[1:])

    try:
        run_tui()
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Soranin terminated by user.\n")
        return 0
    except Exception as exc:
        sys.stderr.write(f"\n[!] Fatal error: {exc}\n")
        return 1
    finally:
        sys.stdout.write("\n[+] Goodbye.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
