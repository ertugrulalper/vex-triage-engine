# Contributing to VEX Triage Engine

Thank you for your interest in contributing to `vex-triage-engine`.

## Prerequisites

- Python `3.11`, `3.12`, or `3.13`
- [`uv`](https://docs.astral.sh/uv/) package manager

## Local Development Setup

Clone the repository and install all runtime and development dependencies:

```bash
git clone https://github.com/ertugrulalper/vex-triage-engine.git
cd vex-triage-engine
uv sync
```

## Quality Checks & Tests

Run all checks locally before opening a pull request:

```bash
# Lint and formatting checks
uv run ruff check .
uv run ruff format --check .

# Strict static type checking
uv run mypy src

# Full test suite (matches headless CI settings)
NO_COLOR=1 COLUMNS=120 TERM=dumb uv run pytest -v
```

## Adding a New Scanner Parser

Scanner parsers implement the `BaseParser` contract in `src/vex_triage/parsers/base.py`:

1. Create a new parser module under `src/vex_triage/parsers/<scanner>.py` subclassing `BaseParser`.
2. Define class attributes `name`, `display_name`, `description`, and `supported_extensions`.
3. Implement:
   - `can_parse(self, data: object) -> bool` with tight schema checks so auto-detection stays deterministic.
   - `parse(self, data: object) -> list[NormalizedFinding]` using the safe helpers in `vex_triage.parsers.base` (`as_dict`, `as_list`, `clean_str`, `extract_first_cwe`, `compact_evidence`, `normalize_raw_data`).
4. Register the parser in `_build_default_parsers()` in `src/vex_triage/parsers/registry.py` (ordered from strictest to broadest schema) and export it in `src/vex_triage/parsers/__init__.py`.
5. Add synthetic test fixtures under `tests/fixtures/` and thorough unit tests in `tests/test_parsers.py`.

## Pull Request Guidelines

- Keep pull requests focused on a single feature, parser, or fix.
- Maintain strict typing (`mypy --strict`) and clean `ruff` lint/format compliance.
- Add unit tests for all new behavior, edge cases, and security boundaries.
- Never commit `.env` files, API keys, credentials, or real proprietary vulnerability scan reports. Use synthetic fixtures only.
