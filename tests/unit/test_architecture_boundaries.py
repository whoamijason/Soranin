"""Automated AST verification of Soranin Clean Architecture layer boundaries."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "soranin"


def _collect_imports_and_prints(path: Path) -> tuple[set[str], bool]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    has_print = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
        ):
            has_print = True
    return imports, has_print


def _assert_no_forbidden(directory: Path, forbidden_prefixes: tuple[str, ...]) -> None:
    for py_file in sorted(directory.rglob("*.py")):
        imports, has_print = _collect_imports_and_prints(py_file)
        assert not has_print, f"Forbidden print() call found in {py_file}"
        for imp in imports:
            for prefix in forbidden_prefixes:
                assert not (imp == prefix or imp.startswith(f"{prefix}.")), (
                    f"Architecture violation in {py_file}: forbidden import '{imp}'"
                )


def test_domain_layer_is_pure_stdlib() -> None:
    _assert_no_forbidden(
        SRC_ROOT / "domain",
        (
            "aiohttp",
            "httpx",
            "trio",
            "curses",
            "sqlite3",
            "dotenv",
            "phonenumbers",
            "dns",
            "ddgs",
            "bs4",
            "tenacity",
            "holehe",
            "ignorant",
            "soranin.application",
            "soranin.infrastructure",
            "soranin.presentation",
        ),
    )


def test_application_layer_depends_only_inward() -> None:
    _assert_no_forbidden(
        SRC_ROOT / "application",
        (
            "aiohttp",
            "httpx",
            "trio",
            "curses",
            "sqlite3",
            "dotenv",
            "phonenumbers",
            "dns",
            "ddgs",
            "bs4",
            "tenacity",
            "soranin.infrastructure",
            "soranin.presentation",
        ),
    )


def test_infrastructure_never_imports_presentation_or_prints() -> None:
    _assert_no_forbidden(
        SRC_ROOT / "infrastructure",
        ("curses", "soranin.presentation"),
    )


def test_tui_controller_is_humble_object_without_curses() -> None:
    controller = SRC_ROOT / "presentation" / "tui" / "controller.py"
    imports, has_print = _collect_imports_and_prints(controller)
    assert not has_print
    assert "curses" not in imports
