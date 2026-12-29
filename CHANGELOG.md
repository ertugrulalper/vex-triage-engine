# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

### Added

- **Modular Package Architecture:** Full rewrite from single-file prototype to a strictly typed (`mypy --strict`), `src/`-layout Python 3.11+ package managed with `uv` and exposed via the `vex-triage` CLI.
- **Model-Agnostic Async LLM Providers:** Native async clients using `httpx` for OpenAI-compatible APIs (OpenAI, OpenRouter, Ollama, vLLM, Groq), native Anthropic Messages API, and native Google Gemini `generateContent` API, backed by `pydantic-settings` and redacted `SecretStr` credentials.
- **Six Scanner Parsers & Priority Registry:** Auto-detecting `ParserRegistry` with bounded streaming reads (50 MiB limit) supporting:
  - SARIF v2.1.0 (`.sarif`, `.json`) covering Semgrep, CodeQL, Snyk, Checkov, Bandit, and Gitleaks
  - Aqua Trivy (`.json`)
  - OWASP ZAP (`.json`)
  - Anchore Grype (`.json`)
  - ProjectDiscovery Nuclei (`.jsonl`, `.json`)
  - Invicti / Netsparker (`.json`, dict and list exports)
- **Resilient Async Triage Engine:** Semaphore-bounded concurrent execution, deterministic SHA-256 deduplication, exponential backoff retries, isolated per-finding failure fallback to `in_triage`, local deterministic hash cache (`clear-cache`), and zero-network `--dry-run` token/cache planning.
- **Multi-Format Exporters:** Production exporters for OWASP CycloneDX v1.6 VEX (`cyclonedx`), OpenVEX v0.2.0 (`openvex`), Markdown executive summary (`markdown`), and normalized JSON (`json`).
- **Sandboxed Stdio MCP Server:** `vex-triage mcp` server exposing 5 tools (`list_supported_scanners`, `inspect_scan_report`, `preview_triage_plan`, `triage_scan_report`, `export_vex_assessments`) with `WorkspaceGuard` path containment and zero-API-key code-aware triage export.
- **CLI & CI/CD Policy Gating:** Typer + Rich CLI (`version`, `check-config`, `parsers`, `inspect`, `triage`, `clear-cache`, `mcp`) with `--severity` filtering and `--fail-on` exit code `2` policy gating.
- **Open-Source Release Standardization:** MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, complete PyPI package metadata, and GitHub Actions CI matrix across Python 3.11, 3.12, and 3.13.

### Security

- Enforced TLS verification (`LLM_VERIFY_TLS=true`) and disabled outbound HTTP redirects across all LLM provider clients to prevent credential exfiltration and SSRF redirects.
- Hardened URL, hostname, port, and Gemini model identifier validation in configuration loading.
- Added ReDoS-safe pre-egress `SecretRedactor` scrubbing secrets from scanner findings, CLI errors, and MCP responses, plus escaped `<untrusted_scanner_finding>` prompt-injection delimiters.
- Implemented symlink-safe bounded file reads and atomic `0o600` file writes for exported VEX documents and cache files.
- Enforced strict canonical workspace containment, input size/count bounds, and `stderr`-only diagnostics in the stdio MCP server.

[1.0.0]: https://github.com/ertugrulalper/vex-triage-engine/releases/tag/v1.0.0
