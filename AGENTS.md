# AGENTS.md

Soranin is a small Python OSINT framework (curses TUI) for email and phone lookups. No tests, lint config, CI, or lockfile exist; dependencies are installed in the checked-out `venv/` (Python 3.14).

## Run & verify

- Run from the repo root so relative output lands in `Results/`: `venv/bin/python main.py`
- `main.py` requires an interactive TTY of at least 75x25; it cannot be smoke-tested through a pipe. For syntax checks use `venv/bin/python -m py_compile main.py config.py engines/*.py utils/*.py`.
- On startup, missing `HIBP_API_KEY` / `SERPAPI_KEY` print warnings and wait for ENTER before the TUI (`config.validate_environment`). Other missing keys are skipped per-module at runtime. API keys load from `.env` via `python-dotenv`.
- Fresh install deps (README): `pip install python-dotenv aiohttp trio httpx holehe git+https://github.com/megadose/ignorant.git`.

## Architecture / wiring

- `main.py`: curses menu plus dynamic plugin loader. It scans every module in `engines/` (except `base_plugin`) and registers every imported `BasePlugin` subclass. **Import errors in plugins are swallowed silently**, so a broken engine just disappears from the menu.
- Adding an engine: create `engines/<name>.py` with a `BasePlugin` subclass; no menu registration needed. Implement `menu_name`, `input_prompt`, `validate_input`, `run_async`, `export_to_csv`; override `normalize_input` if needed. `BasePlugin.execute` handles prompting, logging, `asyncio.run`, and writing `report.json`/`report.txt`/`report.csv`.
- **`email_engine.py` and `phone_engine.py` each contain both legacy top-level functions (`investigate_email`, `save_email_csv`, etc.) and the `*EnginePlugin` classes actually used by the TUI.** Changes to the legacy functions will not affect normal runs; update the plugin class (and its methods) as well.
- Module-level `asyncio.Semaphore(15)` limits concurrent HTTP requests in each engine. `Holehe`/`Ignorant` run in a dedicated `ThreadPoolExecutor` with their own `trio.run` loop; keep them off the main aiohttp event loop.
- `Holehe` honors `PROXIES_LIST` from `config.py`; `Ignorant` currently ignores the proxies argument (passes `[]`).
- `utils/logger.py` `setup_dual_logger` monkey-patches `sys.stdout` and captures async/thread output to `Results/<target>_<YYYY-MM-DD_HH-MM-SS>/report.txt`, sanitizing ANSI codes. Always close the logger; target names are folder-sanitized (`+` -> `plus`, `@` -> `_at_`).

## Conventions

- Identifiers, comments, UI strings, and report headers are in English; follow that style.
- API keys and proxies live in `config.py` / `.env` only; do not hardcode credentials.
- `utils/validators.py` rejects disposable-domain emails only with a warning (still valid); phones are normalized to E.164 (`+` required, `00` converted).
