"""Testable Humble Object menu state controller for the Soranin TUI (zero curses import)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class MenuAction(StrEnum):
    """Actions supported by the interactive Soranin TUI menu."""

    EMAIL_OSINT = "email_osint"
    EMAIL_FREE_ONLY = "email_free_only"
    PHONE_OSINT = "phone_osint"
    PHONE_FREE_ONLY = "phone_free_only"
    PROVIDER_STATUS = "provider_status"
    EXIT = "exit"


@dataclass(frozen=True)
class MenuItem:
    """Single selectable entry in a TUI menu."""

    label: str
    action: MenuAction


@dataclass
class MenuState:
    """Pure state machine governing menu selection and navigation."""

    title: str
    items: tuple[MenuItem, ...]
    current_index: int = field(default=0)

    def move_up(self) -> int:
        if self.current_index > 0:
            self.current_index -= 1
        return self.current_index

    def move_down(self) -> int:
        if self.current_index < len(self.items) - 1:
            self.current_index += 1
        return self.current_index

    @property
    def selected_item(self) -> MenuItem:
        return self.items[self.current_index]


def build_main_menu() -> MenuState:
    """Construct the default Soranin TUI main menu."""
    return MenuState(
        title="SEE THE WORLD IN A DIFFERENT WAY",
        items=(
            MenuItem("Email / Gmail OSINT (Full Auto-Cascade)", MenuAction.EMAIL_OSINT),
            MenuItem("Email / Gmail OSINT (Zero-Key Free Only)", MenuAction.EMAIL_FREE_ONLY),
            MenuItem("Phone Number OSINT (Full Auto-Cascade)", MenuAction.PHONE_OSINT),
            MenuItem("Phone Number OSINT (Zero-Key Free Only)", MenuAction.PHONE_FREE_ONLY),
            MenuItem("Provider & Config Status", MenuAction.PROVIDER_STATUS),
            MenuItem("Exit", MenuAction.EXIT),
        ),
    )


__all__ = ["MenuAction", "MenuItem", "MenuState", "build_main_menu"]
