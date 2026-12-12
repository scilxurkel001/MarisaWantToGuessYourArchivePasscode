# Repository Guidelines

## Project Structure & Module Organization
- `src/marisawanttoguessyourarchivepasscode/` — application package: `__init__.py` (entry point), `ui.py` (PySide6 interface), `recovery.py` (CPU/GPU candidate search), `extraction.py` (hash extraction via external tools).
- `app.py` — convenience launcher (`uv run app.py`).
- `tests/` — pytest suite (`test_recovery.py`, `test_ui.py`, `test_extraction.py`, `test_progress.py`).
- `assets/` and `hashcat/` — bundled third-party tools (7z2hashcat, John the Ripper, Hashcat). Treat as vendored; do not edit or reformat.
- `pyproject.toml`, `uv.lock`, `.python-version` — packaging, locked dependencies, Python 3.12 pin. Sample archives (`app.zip`, `app.7z`) live at the root.

## Build, Test, and Development Commands
- `uv sync --group dev` — install runtime and dev dependencies (pytest, ruff).
- `uv run marisawanttoguessyourarchivepasscode` or `uv run app.py` — launch the desktop app.
- `uv run pytest` — run the full test suite (`testpaths = ["tests"]`).
- `uv run ruff check src tests app.py` — lint first-party code.
- `uv build` — build distributions into `dist/` (uv_build backend).

## Coding Style & Naming Conventions
- Python 3.12+; 4-space indentation; Ruff-enforced 100-character lines (`target-version = "py312"`).
- Use type hints and `from __future__ import annotations`; prefer frozen dataclasses for value objects (see `Search` in `recovery.py`).
- Naming: `snake_case` for functions/modules, `PascalCase` for classes, `UPPER_SNAKE` for constants. Add a short module docstring.

## Testing Guidelines
- Framework: pytest (>=8). Name files `test_<area>.py` and functions `test_<behavior>`.
- Tests generate small encrypted ZIP/7Z fixtures in temp dirs; mock GPU/Hashcat interactions rather than requiring hardware.
- Run `uv run pytest` before every change; add regression tests for candidate ordering, bounds, Unicode, and cancellation logic. Real RAR/GPU integration needs external tools and is not covered by CI-style runs.

## Commit & Pull Request Guidelines
- No Git history exists yet; adopt concise, imperative subject lines (e.g., "Fix inclusive bounds for Unicode alphabets"), optionally scoped (`recovery: ...`).
- PRs should describe the change and rationale, link related issues, list test/lint results, and include screenshots for UI changes.

## Security & Configuration Tips
- Use only archives you own or are authorized to recover. Never log passwords or raw hashes; keep Hashcat potfile/logfile/restore writes disabled.
- RAR support requires UnRAR or 7-Zip on PATH; GPU mode resolves Hashcat from `hashcat/`, the working directory, then PATH.
