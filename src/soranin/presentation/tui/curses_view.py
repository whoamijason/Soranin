"""Thin curses TUI view wired to MenuState and InvestigationOrchestrator."""

from __future__ import annotations

import asyncio
import contextlib
import curses
import os
import random
import sys

from soranin.bootstrap import SoraninAppContainer, create_container
from soranin.domain.models import InvestigationOptions
from soranin.presentation.events import (
    ConsoleEventSink,
    format_provider_status_table,
    format_report_summary,
)
from soranin.presentation.tui.controller import MenuAction, MenuState, build_main_menu

SORANIN_ASCII_ART = r"""

                        ░░░░░░░░░░░░░░░░░░░░░░░░
                  ░░░░░░░░░░▒▒░░░░░░░░░░░░░░░░░░░░
              ░░░░░░░░▒▒▒▒▒▒▓▓▒▒▒▒░░▒▒▒▒▒▒▒▒░░░░░░░░
            ░░░░░░▒▒▒▒▓▓▒▒▒▒░░░░░░░░░░░░░░░░░░▒▒▒▒░░░░
          ░░░░▒▒▓▓▓▓▒▒░░▒▒░░▒▒▒▒▒▒▒▒▒▒▒▒░░░░░░░░░░▒▒▒▒░░
        ░░░░▒▒▓▓▒▒▒▒▒▒▓▓▓▓▓▓▓▓▓▓████▓▓▓▓▓▓▒▒░░░░░░░░▒▒▒▒░░
      ░░░░▓▓██▒▒░░▒▒▓▓▓▓▓▓▒▒▓▓████▓▓░░  ▓▓██▓▓▒▒░░░░  ▒▒▒▒
    ░░░░▒▒▓▓▒▒▒▒▓▓██▓▓▒▒░░░░████████▒▒▒▒▒▒▓▓▓▓░░▒▒░░░░  ░░░░
    ░░▒▒▓▓▒▒▓▓▓▓▓▓▓▓▒▒░░░░░░▓▓▒▒▓▓██████▒▒▒▒▓▓  ░░▒▒▒▒░░  ░░
  ░░▒▒▓▓▓▓▓▓▓▓▓▓▓▓▒▒░░      ▓▓▒▒▒▒██████░░▒▒▒▒      ░░▒▒▒▒
░░░░▓▓▓▓▓▓▓▓▓▓▒▒▒▒▒▒░░      ▓▓▒▒▒▒░░▒▒░░▒▒▒▒▒▒      ░░░░░░▒▒
  ░░▒▒▒▒▒▒▒▒▒▒▒▒░░▒▒░░░░    ░░▓▓░░░░░░▒▒▒▒▒▒░░      ░░░░░░░░
    ░░  ░░░░░░▒▒▒▒▒▒░░░░░░░░  ░░▒▒▒▒▒▒▒▒░░░░░░░░
          ░░░░░░░░░░▒▒▒▒▒▒░░░░░░  ░░░░░░░░░░░░░░
              ░░░░░░░░░░░░░░▒▒▒▒▒▒▒▒▒▒░░░░
                ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

   [ SORANIN v2.0 - CLEAN OSINT FRAMEWORK ]
"""


class CursesTUIView:
    """Humble curses view delegating menu logic to MenuState and OSINT work to orchestrator."""

    def __init__(
        self,
        stdscr: curses.window,
        container: SoraninAppContainer,
        menu: MenuState | None = None,
    ) -> None:
        self.stdscr = stdscr
        self.container = container
        self.menu = menu or build_main_menu()
        curses.curs_set(0)
        self.stdscr.keypad(True)
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_RED, -1)
        try:
            curses.init_color(9, 500, 0, 0)
            curses.init_pair(2, 9, -1)
            self.primary_color = curses.color_pair(2)
        except curses.error:
            self.primary_color = curses.color_pair(1)

    def draw_interface(self) -> bool:
        self.stdscr.clear()
        height, width = self.stdscr.getmaxyx()
        red_color = self.primary_color

        if height < 25 or width < 75:
            message = "Terminal too small. Minimum 75x25"
            with contextlib.suppress(curses.error):
                self.stdscr.addstr(
                    height // 2, max(0, (width // 2) - (len(message) // 2)), message, red_color
                )
            self.stdscr.refresh()
            return False

        self.stdscr.attron(red_color)
        self.stdscr.border(0, 0, 0, 0, 0, 0, 0, 0)
        self.stdscr.attroff(red_color)

        ascii_art = SORANIN_ASCII_ART.strip("\n").split("\n")
        title = f"=== {self.menu.title} ==="
        subtitle = "[ ↑/↓: Navigate | SPACE/ENTER: Select | Q: Quit ]"
        total_elements = len(ascii_art) + 5 + len(self.menu.items)
        start_y = max(1, (height // 2) - (total_elements // 2))

        self.stdscr.attron(red_color)
        for i, line in enumerate(ascii_art):
            x = (width // 2) - (len(line) // 2)
            with contextlib.suppress(curses.error):
                self.stdscr.addstr(start_y + i, max(0, x), line)
        self.stdscr.attroff(red_color)

        title_y = start_y + len(ascii_art) + 2
        try:
            self.stdscr.addstr(
                title_y,
                max(0, (width // 2) - (len(title) // 2)),
                title,
                curses.A_BOLD | curses.A_UNDERLINE | red_color,
            )
            self.stdscr.addstr(
                title_y + 1,
                max(0, (width // 2) - (len(subtitle) // 2)),
                subtitle,
                red_color,
            )
        except curses.error:
            pass

        options_y = title_y + 3
        for i, item in enumerate(self.menu.items):
            text = f" {i + 1}. {item.label} "
            x = max(0, (width // 2) - (len(text) // 2))
            try:
                if i == self.menu.current_index:
                    self.stdscr.addstr(
                        options_y + i,
                        x,
                        f">>{text}<<",
                        curses.A_REVERSE | curses.A_BOLD | red_color,
                    )
                else:
                    self.stdscr.addstr(options_y + i, x, f"  {text}  ", red_color)
            except curses.error:
                pass

        self.stdscr.refresh()
        return True

    def animate_splash_screen(self) -> None:
        ascii_art = SORANIN_ASCII_ART.strip("\n").split("\n")
        noise_chars = ["░", "▒", "▓", "█", "#", "@", "%", "*"]
        total_frames = 14

        for frame in range(total_frames + 1):
            self.stdscr.clear()
            height, width = self.stdscr.getmaxyx()
            if height < 25 or width < 75:
                break
            self.stdscr.attron(self.primary_color)
            self.stdscr.border(0, 0, 0, 0, 0, 0, 0, 0)
            noise_level = 1.0 - (frame / total_frames)
            start_y = max(1, (height // 2) - (len(ascii_art) // 2))
            for i, line in enumerate(ascii_art):
                blurred = "".join(
                    random.choice(noise_chars)  # noqa: S311
                    if char not in (" ", "\n") and random.random() < noise_level  # noqa: S311
                    else char
                    for char in line
                )
                x = max(0, (width // 2) - (len(blurred) // 2))
                with contextlib.suppress(curses.error):
                    self.stdscr.addstr(start_y + i, x, blurred)
            self.stdscr.attroff(self.primary_color)
            self.stdscr.refresh()
            curses.napms(60)
        curses.napms(250)

    def _clear_terminal(self) -> None:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()

    def _execute_action(self, action: MenuAction) -> None:
        curses.endwin()
        self._clear_terminal()
        try:
            if action == MenuAction.PROVIDER_STATUS:
                items = self.container.registry.inspect_availability(self.container.settings)
                backends = self.container.search_backend.available_backends(self.container.settings)
                sys.stdout.write(
                    format_provider_status_table(
                        items, backends, len(self.container.settings.proxies)
                    )
                )
            elif action in {MenuAction.EMAIL_OSINT, MenuAction.EMAIL_FREE_ONLY}:
                self._run_interactive_investigation(
                    mode="email",
                    free_only=(action == MenuAction.EMAIL_FREE_ONLY),
                )
            elif action in {MenuAction.PHONE_OSINT, MenuAction.PHONE_FREE_ONLY}:
                self._run_interactive_investigation(
                    mode="phone",
                    free_only=(action == MenuAction.PHONE_FREE_ONLY),
                )
        except KeyboardInterrupt:
            sys.stdout.write("\n[!] Action cancelled by user.\n")
        except Exception as exc:
            sys.stdout.write(f"\n[!] Unexpected error: {exc}\n")

        sys.stdout.write("\n[[-] Press ENTER to return to the menu...]")
        sys.stdout.flush()
        with contextlib.suppress(KeyboardInterrupt, EOFError):
            input()

    def _run_interactive_investigation(self, *, mode: str, free_only: bool) -> None:
        prompt = (
            "Enter the email address to investigate (Ctrl+C to cancel)"
            if mode == "email"
            else "Enter the phone number in E.164 format (e.g., +34666777888) (Ctrl+C to cancel)"
        )
        sys.stdout.write(f"\n{'=' * 66}\n  {prompt}\n{'=' * 66}\n>> ")
        sys.stdout.flush()
        raw = input().strip()
        if not raw:
            sys.stdout.write("[!] No input provided. Returning to menu.\n")
            return

        async def _execute() -> None:
            fresh = create_container(self.container.settings)
            try:
                target = (
                    fresh.orchestrator.prepare_email(raw)
                    if mode == "email"
                    else fresh.orchestrator.prepare_phone(raw)
                )
                options = InvestigationOptions(
                    free_only=free_only,
                    provider_timeout_seconds=fresh.settings.provider_timeout_seconds,
                    max_concurrency=fresh.settings.max_concurrency,
                )
                sink = ConsoleEventSink(sys.stdout)
                report, _ = await fresh.orchestrator.investigate(
                    target,
                    options=options,
                    sink=sink,
                    save_reports=True,
                )
                sys.stdout.write(format_report_summary(report))
            finally:
                await fresh.close()

        try:
            asyncio.run(_execute())
        except ValueError as exc:
            sys.stdout.write(f"[!] Invalid input: {exc}\n")

    def run(self) -> None:
        if os.environ.get("SORANIN_NO_SPLASH") != "1":
            self.animate_splash_screen()
        while True:
            has_space = self.draw_interface()
            key = self.stdscr.getch()
            if not has_space:
                if key in (ord("q"), ord("Q")):
                    break
                continue
            if key == curses.KEY_UP:
                self.menu.move_up()
            elif key == curses.KEY_DOWN:
                self.menu.move_down()
            elif key in (ord(" "), curses.KEY_ENTER, 10, 13):
                action = self.menu.selected_item.action
                if action == MenuAction.EXIT:
                    break
                self._execute_action(action)
            elif key in (ord("q"), ord("Q")):
                break


def run_tui(container: SoraninAppContainer | None = None) -> None:
    """Launch the interactive curses TUI application."""
    app_container = container or create_container()

    def _entry(stdscr: curses.window) -> None:
        view = CursesTUIView(stdscr, app_container)
        view.run()

    curses.wrapper(_entry)


__all__ = ["SORANIN_ASCII_ART", "CursesTUIView", "run_tui"]
