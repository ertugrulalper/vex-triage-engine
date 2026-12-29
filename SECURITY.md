# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Please report suspected vulnerabilities privately through GitHub Security Advisories:

- https://github.com/ertugrulalper/vex-triage-engine/security/advisories/new

Include a clear description of the issue, affected version, reproduction steps, and potential impact.

### Response Expectations

- **Initial acknowledgement:** Within 48 hours of submission.
- **Triage and status update:** Within 7 calendar days with severity assessment and remediation plan.
- **Coordinated disclosure:** Public advisories are published after a fix is released and verified.

## Built-In Security Controls

`vex-triage-engine` is designed for untrusted vulnerability scan inputs and CI/CD execution:

- **Strict Transport Security:** Outbound LLM HTTP clients enforce TLS certificate verification (`LLM_VERIFY_TLS=true` by default), validate URL schemes/hosts, reject embedded URL credentials, and disable automatic HTTP redirects to prevent credential leakage and SSRF pivots.
- **Pre-Egress Secret Redaction & Prompt Fencing:** Scanner findings pass through a ReDoS-safe `SecretRedactor` (scrubbing API keys, tokens, private keys, and URL/header credentials) and are wrapped in escaped `<untrusted_scanner_finding>` prompt-injection fences before any LLM egress.
- **Workspace Sandboxing (MCP Mode):** The stdio MCP server enforces canonical, symlink-free containment within `--workspace-root` (or `VEX_TRIAGE_WORKSPACE_ROOT`) via `WorkspaceGuard`, rejecting path traversal, symlink escapes, null bytes, and control characters, while routing all diagnostics strictly to `stderr`.
- **Hardened File I/O:** Scanner inputs use symlink-safe bounded reads (50 MiB limit), and all exported VEX reports and local cache entries are written atomically with owner-only `0o600` permissions.
