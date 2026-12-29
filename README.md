# VEX Triage Engine

[![CI](https://github.com/ertugrulalper/vex-triage-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/ertugrulalper/vex-triage-engine/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CycloneDX v1.6](https://img.shields.io/badge/CycloneDX-v1.6-009688.svg)](https://cyclonedx.org/capabilities/vex/)
[![OpenVEX v0.2.0](https://img.shields.io/badge/OpenVEX-v0.2.0-4c1.svg)](https://github.com/openvex/spec)
[![MCP](https://img.shields.io/badge/MCP-stdio%20server-8A2BE2.svg)](https://modelcontextprotocol.io/)

`vex-triage-engine` is a model-agnostic, asynchronous DevSecOps vulnerability triage engine that normalizes SAST, SCA, IaC, and DAST scanner outputs, performs exploitability triage with any OpenAI-compatible, Anthropic, Gemini, or local LLM (or directly via an IDE coding agent over MCP), and emits compliant **CycloneDX v1.6 VEX**, **OpenVEX v0.2.0**, **Markdown**, and **JSON** reports.

## Architecture Overview

```mermaid
flowchart LR
    Reports["Scanner Reports<br/>(SARIF, Trivy, ZAP, Grype, Nuclei, Invicti)"] --> Registry["ParserRegistry<br/>(Auto-Detect &amp; 50 MiB Bounded Read)"]

    Registry --> Redactor["SecretRedactor &amp; Prompt Fence<br/>(&lt;untrusted_scanner_finding&gt;)"]
    Redactor --> Engine["Local Hash Cache &amp; Async TriageEngine<br/>(OpenAI-Compat / Anthropic / Gemini / Ollama)"]
    Engine --> Exporters["Exporters (Atomic 0o600)<br/>(CycloneDX v1.6, OpenVEX v0.2.0, Markdown, JSON)"]

    MCP["Stdio MCP Server<br/>(5 Tools + WorkspaceGuard)"] <--> Registry
    MCP <--> Engine
    MCP --> Exporters
```

## Supported Scanners

Run `uv run vex-triage parsers` to inspect the active priority-ordered parser registry:

| Key | Scanner | Tools Covered | File Extensions |
| :--- | :--- | :--- | :--- |
| `sarif` | SARIF v2.1.0 | Universal SARIF 2.1.0 logs (Semgrep, CodeQL, Snyk, Checkov, Bandit, Gitleaks) | `.sarif`, `.json` |
| `trivy` | Trivy | Aqua Trivy OS/library CVEs and IaC misconfigurations | `.json` |
| `zap` | OWASP ZAP | OWASP ZAP DAST alert reports | `.json` |
| `grype` | Anchore Grype | Anchore Grype SCA container and SBOM vulnerability reports | `.json` |
| `nuclei` | Nuclei | ProjectDiscovery Nuclei JSON and JSONL scan exports | `.jsonl`, `.json` |
| `invicti` | Invicti | Invicti (Netsparker) DAST reports (dict and list exports) | `.json` |

Auto-detection (`--scanner auto`, the default) checks schemas in the priority order shown above.

## Installation & Quick Start

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Install dependencies
uv sync

# 2. Configure your LLM provider (ignored by git)
cp .env.example .env

# 3. Verify package version and redacted configuration
uv run vex-triage --version
uv run vex-triage check-config

# 4. List supported scanner parsers
uv run vex-triage parsers

# 5. Inspect a scan report locally (zero network calls)
uv run vex-triage inspect tests/fixtures/trivy_sample.json

# 6. Preview deduplication, cache hits, redaction, and token budget (zero network calls)
uv run vex-triage triage tests/fixtures/trivy_sample.json --dry-run

# 7. Run async VEX triage and export all formats
uv run vex-triage triage tests/fixtures/trivy_sample.json \
  --severity medium \
  --format cyclonedx,openvex,markdown,json \
  --output-dir ./vex-output
```

### Local Cache Management

Triage results are cached locally under `.vex-triage-cache` by deterministic finding fingerprint, model identifier, and prompt version:

```bash
# Count cached entries without deleting
uv run vex-triage clear-cache --dry-run

# Clear all cached entries
uv run vex-triage clear-cache
```

Pass `--no-cache` or `--cache-dir <path>` to `vex-triage triage` to bypass or relocate the cache.

## Provider Configuration Examples

Configure via `.env`, environment variables, or CLI flags (`--provider`, `--base-url`, `--model`, `--concurrency`, `--verify-tls/--no-verify-tls`). See [.env.example](.env.example) for the complete template.

### OpenAI / OpenAI-Compatible (OpenAI, OpenRouter, Groq, vLLM, Ollama)

```dotenv
# OpenAI
LLM_PROVIDER=openai_compat
LLM_API_KEY=sk-replace-with-your-api-key
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-4o-mini

# OpenRouter
# LLM_PROVIDER=openai_compat
# LLM_API_KEY=sk-or-replace-with-your-key
# LLM_BASE_URL=https://openrouter.ai/api/v1
# LLM_MODEL=openai/gpt-4o-mini

# Local Ollama or vLLM (no API key required on loopback hosts)
# LLM_PROVIDER=openai_compat
# LLM_BASE_URL=http://localhost:11434/v1
# LLM_MODEL=llama3.3:70b
```

### Anthropic Claude (Native Messages API)

```dotenv
LLM_PROVIDER=anthropic
LLM_API_KEY=sk-ant-replace-with-your-anthropic-key
LLM_BASE_URL=https://api.anthropic.com
LLM_MODEL=claude-sonnet-4-20250514
```

### Google Gemini (Native `generateContent` API)

```dotenv
LLM_PROVIDER=gemini
LLM_API_KEY=replace-with-your-gemini-api-key
LLM_BASE_URL=https://generativelanguage.googleapis.com
LLM_MODEL=gemini-2.5-flash
```

### Runtime Tuning

```dotenv
LLM_TIMEOUT_SECONDS=60.0
LLM_MAX_CONCURRENCY=5
LLM_VERIFY_TLS=true
```

## CI/CD Security Gate Example

Use `--severity` and `--fail-on` to enforce VEX policy gates in CI pipelines. When any triaged finding matches a state listed in `--fail-on` (such as `exploitable`), `vex-triage triage` writes all requested VEX artifacts and exits with code `2`:

```bash
uv run vex-triage triage reports/semgrep.sarif \
  --severity high \
  --format cyclonedx,openvex,markdown \
  --output-dir ./vex-output \
  --fail-on exploitable
```

Example GitHub Actions step:

```yaml
- name: Run VEX Triage Security Gate
  env:
    LLM_PROVIDER: openai_compat
    LLM_BASE_URL: https://api.openai.com/v1
    LLM_MODEL: gpt-4o-mini
    LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
  run: |
    uv run vex-triage triage reports/trivy.json \
      --severity high \
      --format cyclonedx,openvex,markdown \
      --output-dir ./vex-output \
      --fail-on exploitable
```

Valid `--fail-on` values match official CycloneDX v1.6 states: `exploitable`, `in_triage`, `not_affected`, `false_positive`, `resolved`, `resolved_with_pedigree`.

## MCP Server Integration (`vex-triage mcp`)

`vex-triage-engine` ships a sandboxed stdio Model Context Protocol (MCP) server for AI coding agents (Antigravity, Cursor, Claude Desktop). All file reads and report writes are strictly restricted to `--workspace-root` (or `VEX_TRIAGE_WORKSPACE_ROOT`), and diagnostics are routed exclusively to `stderr`.

Add the following entry to your `mcp_config.json`:

```json
{
  "mcpServers": {
    "vex-triage": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/vex-triage-engine",
        "run",
        "vex-triage",
        "mcp",
        "--workspace-root",
        "/path/to/target-repo"
      ]
    }
  }
}
```

### Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `list_supported_scanners` | Lists all 6 registered scanner parsers, file extensions, and supported export formats. |
| `inspect_scan_report` | Parses, filters, redacts secrets, and paginates findings inside the workspace, returning canonical SHA-256 fingerprints. |
| `preview_triage_plan` | Runs a zero-egress dry run reporting deduplication counts, cache hits, redacted secrets, and estimated input tokens. |
| `triage_scan_report` | Executes the configured async LLM `TriageEngine` on a workspace report and writes `0o600` VEX artifacts. |
| `export_vex_assessments` | Validates agent-authored VEX decisions against the parsed report and writes official CycloneDX v1.6, OpenVEX v0.2.0, Markdown, and JSON reports. |

### Zero-API-Key Code-Aware Triage Workflow

`export_vex_assessments` enables code-aware VEX generation without configuring any separate LLM API key:

1. Your IDE coding agent calls `inspect_scan_report` on a scanner report in your repository to receive redacted findings and their deterministic `fingerprint` values.
2. The agent inspects your actual source files, call graphs, configuration, and lockfiles to verify whether each finding is genuinely `exploitable`, `not_affected` (with an official CycloneDX justification), or `false_positive`.
3. The agent submits its structured assessments to `export_vex_assessments`, which strictly validates every CycloneDX v1.6 state/justification pairing against the original scan findings and writes compliant VEX documents atomically to `output_dir`.

## Security by Design

- **Strict TLS & Redirect Blocking:** Outbound LLM HTTP clients enforce TLS verification (`LLM_VERIFY_TLS=true` by default), validate URL schemes/hosts, reject embedded URL credentials, and disable automatic HTTP redirects.
- **Pre-Egress Secret Redaction:** `SecretRedactor` uses ReDoS-safe patterns to scrub API keys, bearer tokens, private keys, and URL/header credentials from findings before LLM egress, as well as from CLI errors and MCP responses.
- **Prompt-Injection Fencing:** Untrusted scanner fields are wrapped in escaped `<untrusted_scanner_finding>` delimiters and parsed against strict CycloneDX v1.6 Pydantic schemas.
- **Workspace Boundary Enforcement:** MCP mode enforces canonical, symlink-free containment within `--workspace-root` via `WorkspaceGuard`, rejecting path traversal, symlink escapes, null bytes, and control characters.
- **Hardened File I/O:** Scanner inputs use symlink-safe bounded reads (50 MiB limit), and all exported VEX documents and cache entries are written atomically with owner-only `0o600` permissions.

See [SECURITY.md](SECURITY.md) for supported versions and vulnerability reporting instructions.

## Development & License

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy src
NO_COLOR=1 COLUMNS=120 TERM=dumb uv run pytest -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for parser authoring and pull request guidelines, and [CHANGELOG.md](CHANGELOG.md) for release notes.

Licensed under the [MIT License](LICENSE).
