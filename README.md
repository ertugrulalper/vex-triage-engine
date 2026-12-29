# VEX Triage Engine

A modular, asynchronous, model-agnostic DevSecOps Python package for normalizing DAST/SCA vulnerability findings, triaging exploitability with LLMs, and generating **OWASP CycloneDX v1.6 VEX (Vulnerability Exploitability eXchange)** documents.

## Key Capabilities

- **Zero Vendor Lock-In:** First-class async clients for OpenAI-compatible endpoints (OpenAI, OpenRouter, Ollama, vLLM, Groq), native Anthropic Messages API, and native Google Gemini `generateContent` API.
- **Strict Security Defaults:** Enforced TLS verification (`LLM_VERIFY_TLS=true` by default), HTTP scheme validation, and redacted `SecretStr` API keys that never leak in logs, tracebacks, or CLI summaries.
- **Official CycloneDX v1.6 Domain Models:** Validated Pydantic v2 models enforcing official CycloneDX v1.6 `VexState` and `VexJustification` enumerations, plus deterministic SHA-256 finding fingerprints.
- **Modern Python Packaging:** `src/` layout targeting Python `>=3.11`, managed with `uv`, strictly typed (`mypy --strict`), and linted with `ruff`.

## Quick Start

### 1. Install Dependencies

```bash
uv sync
```

### 2. Configure LLM Provider

Copy `.env.example` to `.env` and configure your preferred provider and model:

```bash
cp .env.example .env
```

Key environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | `openai_compat` | `openai_compat`, `anthropic`, or `gemini` |
| `LLM_API_KEY` | `None` | API key (`SecretStr`; optional only for local endpoints like Ollama) |
| `LLM_BASE_URL` | Provider default | Base HTTP(S) endpoint URL |
| `LLM_MODEL` | *(required at triage)* | Target model identifier (e.g., `gpt-4o-mini`, `gemini-2.5-flash`, `claude-sonnet-4-20250514`, `llama3.3:70b`) |
| `LLM_TIMEOUT_SECONDS` | `60.0` | Per-request timeout in seconds |
| `LLM_MAX_CONCURRENCY` | `5` | Maximum concurrent LLM requests (`1..50`) |
| `LLM_VERIFY_TLS` | `true` | Enforce TLS certificate verification |

### 3. CLI Usage

```bash
# Inspect CLI commands
uv run vex-triage --help

# Print package version
uv run vex-triage version

# Validate configuration (prints masked summary without leaking secrets)
uv run vex-triage check-config

# List scanner parsers
uv run vex-triage parsers
```

## Development & Verification

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -v
```
