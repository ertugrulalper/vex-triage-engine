"""Stdio MCP server exposing 5 security-hardened VEX triage tools."""

from __future__ import annotations

import logging
import sys
import warnings
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from vex_triage import __version__
from vex_triage.config import TriageSettings, load_settings
from vex_triage.engine import (
    DEFAULT_CACHE_DIR,
    SecretRedactor,
    TriageCache,
    TriageEngine,
)
from vex_triage.exporters import (
    BaseExporter,
    TriageReportBundle,
    get_exporter,
    list_export_formats,
    sanitize_report_stem,
)
from vex_triage.mcp.workspace import WorkspaceBoundaryError, WorkspaceGuard
from vex_triage.models import (
    NormalizedFinding,
    Severity,
    TriageResult,
    VexJustification,
    VexState,
)
from vex_triage.parsers import ParserError, ParserRegistry, create_default_registry
from vex_triage.providers import (
    BaseLLMProvider,
    LLMError,
    create_provider,
)

MCP_SERVER_NAME: Final[str] = "vex-triage-engine"
DEFAULT_INSPECT_LIMIT: Final[int] = 50
MIN_INSPECT_LIMIT: Final[int] = 1
MAX_INSPECT_LIMIT: Final[int] = 200
MAX_TRIAGE_SUMMARY_ITEMS: Final[int] = 200
MAX_EXPORT_ASSESSMENTS: Final[int] = 5_000
MAX_MCP_TRIAGE_FINDINGS: Final[int] = 1_000
MAX_EXPORT_FORMATS: Final[int] = 16
MAX_ASSESSOR_NAME_CHARS: Final[int] = 128
MAX_SCANNER_NAME_CHARS: Final[int] = 64
DEFAULT_MCP_EXPORT_FORMATS: Final[tuple[str, ...]] = ("cyclonedx", "markdown")

_SEVERITY_ORDER: Final[tuple[Severity, ...]] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.UNKNOWN,
)

_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}

SettingsLoader = Callable[[], TriageSettings]
ProviderFactory = Callable[[TriageSettings], BaseLLMProvider]

logger = logging.getLogger(__name__)


class _AgentAssessmentInput(BaseModel):
    """Strict validation schema for agent-submitted VEX assessments."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=512,
        description="Finding ID from the parsed scanner report.",
    )
    fingerprint: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Deterministic SHA-256 finding fingerprint from inspect_scan_report.",
    )
    state: VexState = Field(..., description="Official CycloneDX v1.6 analysis state.")
    justification: VexJustification | None = Field(
        default=None,
        description="Official CycloneDX v1.6 justification (only allowed for 'not_affected').",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence score in the range [0.0, 1.0].",
    )
    detail: str = Field(
        ...,
        min_length=1,
        max_length=16_000,
        description="Technical analysis justification for the VEX decision.",
    )
    remediation: str | None = Field(
        default=None,
        max_length=16_000,
        description="Optional remediation guidance.",
    )

    @field_validator("confidence", mode="before")
    @classmethod
    def _reject_bool_confidence(cls, value: Any) -> Any:
        if isinstance(value, bool):
            msg = "confidence must be a numeric float in [0.0, 1.0], not a boolean."
            raise ValueError(msg)
        return value


def _stderr_showwarning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: Any = None,
    line: str | None = None,
) -> None:
    """Route Python warnings to stderr even if a caller passes file=None or file=sys.stdout."""
    target = sys.stderr if (file is None or file is sys.stdout) else file
    target.write(warnings.formatwarning(message, category, filename, lineno, line))
    target.flush()


def _configure_stderr_logging() -> None:
    """Ensure package diagnostics and Python warnings route strictly to stderr, never stdout."""
    pkg_logger = logging.getLogger("vex_triage")
    for target_logger in (pkg_logger, logger):
        target_logger.handlers = [
            h
            for h in target_logger.handlers
            if not (isinstance(h, logging.StreamHandler) and h.stream is sys.stdout)
        ]
    if not pkg_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        pkg_logger.addHandler(handler)
    pkg_logger.propagate = False
    logger.propagate = True
    warnings.showwarning = _stderr_showwarning


def _validate_scanner_arg(scanner: object) -> str:
    if not isinstance(scanner, str):
        msg = "scanner must be a string."
        raise ValueError(msg)
    cleaned = scanner.strip()
    if len(cleaned) > MAX_SCANNER_NAME_CHARS:
        msg = f"scanner name exceeds maximum length of {MAX_SCANNER_NAME_CHARS} characters."
        raise ValueError(msg)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        msg = "scanner must not contain control characters."
        raise ValueError(msg)
    return cleaned or "auto"


def _validate_bool_arg(value: object, *, name: str) -> bool:
    if not isinstance(value, bool):
        msg = f"{name} must be a boolean."
        raise ValueError(msg)
    return value


def _validate_int_arg(value: object, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"{name} must be an integer."
        raise ValueError(msg)
    return value


def _parse_min_severity(min_severity: str | None) -> Severity | None:
    """Validate and parse an optional minimum severity filter string."""
    if min_severity is None:
        return None
    if not isinstance(min_severity, str):
        msg = "min_severity must be a string or null."
        raise ValueError(msg)
    if not min_severity.strip():
        return None
    normalized = min_severity.strip().lower()
    valid_map = {sev.value: sev for sev in _SEVERITY_ORDER}
    parsed = valid_map.get(normalized)
    if parsed is None:
        valid_values = ", ".join(valid_map.keys())
        msg = f"Invalid min_severity '{min_severity}'. Valid values: {valid_values}."
        raise ValueError(msg)
    return parsed


def _filter_by_severity(
    findings: Sequence[NormalizedFinding],
    min_severity: Severity | None,
) -> list[NormalizedFinding]:
    """Filter findings to those at or above min_severity."""
    if min_severity is None:
        return list(findings)
    min_rank = _SEVERITY_RANK[min_severity]
    return [item for item in findings if _SEVERITY_RANK[item.severity] >= min_rank]


def _resolve_exporters(formats: Sequence[str] | None) -> list[BaseExporter]:
    """Resolve and deduplicate export format names into exporter instances."""
    if formats is None:
        raw_entries: list[Any] = list(DEFAULT_MCP_EXPORT_FORMATS)
    elif isinstance(formats, str | bytes) or not isinstance(formats, Sequence):
        msg = "formats must be a list of export format strings."
        raise ValueError(msg)
    else:
        raw_entries = list(formats)

    if not raw_entries:
        supported = ", ".join(list_export_formats())
        msg = f"At least one export format must be specified ({supported})."
        raise ValueError(msg)

    if len(raw_entries) > MAX_EXPORT_FORMATS:
        msg = f"Too many export formats specified (max {MAX_EXPORT_FORMATS})."
        raise ValueError(msg)

    exporters: list[BaseExporter] = []
    seen: set[str] = set()
    for entry in raw_entries:
        if not isinstance(entry, str):
            msg = "Each export format entry must be a string."
            raise ValueError(msg)
        for token in entry.split(","):
            cleaned = token.strip().lower()
            if not cleaned or cleaned in seen:
                continue
            exporters.append(get_exporter(cleaned))
            seen.add(cleaned)

    if not exporters:
        supported = ", ".join(list_export_formats())
        msg = f"At least one export format must be specified ({supported})."
        raise ValueError(msg)
    return exporters


def _deduplicate_findings(findings: Sequence[NormalizedFinding]) -> list[NormalizedFinding]:
    """Deduplicate findings by deterministic fingerprint while preserving order."""
    seen: set[str] = set()
    unique: list[NormalizedFinding] = []
    for item in findings:
        fp = item.fingerprint
        if fp not in seen:
            seen.add(fp)
            unique.append(item)
    return unique


def _format_validation_error(exc: ValidationError) -> str:
    """Format a Pydantic ValidationError into concise, actionable text."""
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(segment) for segment in err.get("loc", ()))
        message = str(err.get("msg", "Invalid value"))
        parts.append(f"{loc}: {message}" if loc else message)
    return "; ".join(parts) if parts else str(exc)


class VexTriageMCPService:
    """Workspace-sandboxed implementation backing all 5 VEX Triage MCP tools."""

    def __init__(
        self,
        guard: WorkspaceGuard,
        *,
        registry: ParserRegistry | None = None,
        settings_loader: SettingsLoader | None = None,
        provider_factory: ProviderFactory | None = None,
    ) -> None:
        self.guard = guard
        self.registry = registry if registry is not None else create_default_registry()
        self._settings_loader: SettingsLoader = (
            settings_loader if settings_loader is not None else load_settings
        )
        self._provider_factory: ProviderFactory = (
            provider_factory if provider_factory is not None else create_provider
        )

    def _error_payload(
        self,
        exc: Exception,
        *,
        extra_secrets: Sequence[str] = (),
        details: list[str] | None = None,
    ) -> dict[str, Any]:
        """Return a structured, secret-scrubbed MCP tool error dictionary."""
        redactor = SecretRedactor(extra_secrets=extra_secrets)
        raw_message = (
            _format_validation_error(exc)
            if isinstance(exc, ValidationError)
            else (str(exc) or type(exc).__name__)
        )
        safe_message, _ = redactor.redact_text(raw_message)
        payload: dict[str, Any] = {
            "status": "error",
            "error_type": type(exc).__name__,
            "error": safe_message,
        }
        if details:
            safe_details = [redactor.redact_text(item)[0] for item in details]
            payload["details"] = safe_details
        return payload

    def _write_reports(
        self,
        bundle: TriageReportBundle,
        *,
        exporters: Sequence[BaseExporter],
        output_dir: Path,
        report_stem: str,
    ) -> list[dict[str, str]]:
        """Write reports atomically with 0o600 permissions inside the workspace boundary."""
        generated: list[dict[str, str]] = []
        for exporter in exporters:
            target_path = output_dir / exporter.default_filename(report_stem)
            resolved_target = target_path.resolve(strict=False)
            if not resolved_target.is_relative_to(self.guard.root):
                msg = (
                    f"Access denied: generated report path '{target_path.name}' "
                    "escapes workspace boundary."
                )
                raise WorkspaceBoundaryError(msg)
            written_path = exporter.write(bundle, target_path)
            generated.append(
                {
                    "format": exporter.format_name,
                    "path": self.guard.relative_display(written_path),
                }
            )
        return generated

    def list_supported_scanners(self) -> dict[str, Any]:
        """List all registered scanner parsers and supported VEX export formats."""
        scanners = [
            {
                "key": parser.name,
                "display_name": parser.display_name,
                "supported_extensions": list(parser.supported_extensions),
                "description": parser.description,
            }
            for parser in self.registry.list_parsers()
        ]
        return {
            "status": "ok",
            "scanners": scanners,
            "export_formats": list(list_export_formats()),
        }

    def inspect_scan_report(
        self,
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        limit: int = DEFAULT_INSPECT_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Parse, filter, redact, and paginate a scanner report inside the workspace."""
        try:
            validated_limit = _validate_int_arg(limit, name="limit")
            validated_offset = _validate_int_arg(offset, name="offset")
            validated_scanner = _validate_scanner_arg(scanner)
            resolved_path = self.guard.resolve_read_path(file_path)
            severity_filter = _parse_min_severity(min_severity)
            parser_key, all_findings = self.registry.parse_file(
                resolved_path,
                scanner=validated_scanner,
            )
        except (WorkspaceBoundaryError, ParserError, OSError, TypeError, ValueError) as exc:
            return self._error_payload(exc)

        filtered = _filter_by_severity(all_findings, severity_filter)
        sorted_findings = sorted(
            filtered,
            key=lambda item: _SEVERITY_RANK[item.severity],
            reverse=True,
        )

        counts = Counter(item.severity for item in sorted_findings)
        severity_breakdown = {sev.value: counts.get(sev, 0) for sev in _SEVERITY_ORDER}

        effective_limit = max(MIN_INSPECT_LIMIT, min(validated_limit, MAX_INSPECT_LIMIT))
        effective_offset = max(0, validated_offset)
        page = sorted_findings[effective_offset : effective_offset + effective_limit]

        redactor = SecretRedactor()
        redacted_secrets_count = 0
        compact_findings: list[dict[str, Any]] = []

        for finding in page:
            # Preserve the canonical pre-redaction fingerprint so callers can pass it
            # directly to export_vex_assessments for deterministic 1:1 pairing.
            original_fingerprint = finding.fingerprint
            redacted = redactor.redact_finding(finding)
            redacted_secrets_count += redacted.redacted_count
            sanitized = redacted.finding
            compact_findings.append(
                {
                    "id": sanitized.id,
                    "fingerprint": original_fingerprint,
                    "title": sanitized.title,
                    "severity": sanitized.severity.value,
                    "scanner": sanitized.scanner,
                    "component": sanitized.component,
                    "version": sanitized.version,
                    "purl": sanitized.purl,
                    "cwe": sanitized.cwe,
                    "location": sanitized.location,
                    "description": sanitized.description,
                    "evidence": sanitized.evidence,
                }
            )

        has_more = (effective_offset + len(compact_findings)) < len(sorted_findings)
        return {
            "status": "ok",
            "file_path": self.guard.relative_display(resolved_path),
            "detected_scanner": parser_key,
            "total_findings": len(all_findings),
            "filtered_findings": len(sorted_findings),
            "severity_breakdown": severity_breakdown,
            "redacted_secrets_count": redacted_secrets_count,
            "limit": effective_limit,
            "offset": effective_offset,
            "returned_count": len(compact_findings),
            "has_more": has_more,
            "findings": compact_findings,
        }

    def preview_triage_plan(
        self,
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        cache_dir: str | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Run a zero-egress dry-run triage plan estimating dedup, cache hits, and tokens."""
        extra_secrets: list[str] = []
        try:
            validated_use_cache = _validate_bool_arg(use_cache, name="use_cache")
            validated_scanner = _validate_scanner_arg(scanner)
            resolved_path = self.guard.resolve_read_path(file_path)
            severity_filter = _parse_min_severity(min_severity)

            resolved_cache_dir: Path | None = None
            if cache_dir is not None:
                resolved_cache_dir = self.guard.resolve_write_dir(cache_dir)
            elif validated_use_cache:
                resolved_cache_dir = self.guard.resolve_write_dir(str(DEFAULT_CACHE_DIR))

            cache = (
                TriageCache(resolved_cache_dir)
                if validated_use_cache and resolved_cache_dir is not None
                else None
            )

            settings = self._settings_loader()
            if settings.llm_api_key is not None:
                raw_key = settings.llm_api_key.get_secret_value()
                if raw_key:
                    extra_secrets.append(raw_key)

            parser_key, all_findings = self.registry.parse_file(
                resolved_path,
                scanner=validated_scanner,
            )
            filtered = _filter_by_severity(all_findings, severity_filter)
            engine = TriageEngine(settings, cache=cache)
            summary = engine.dry_run(filtered)
        except (
            WorkspaceBoundaryError,
            ParserError,
            ValidationError,
            OSError,
            TypeError,
            ValueError,
        ) as exc:
            return self._error_payload(exc, extra_secrets=extra_secrets)

        return {
            "status": "ok",
            "file_path": self.guard.relative_display(resolved_path),
            "detected_scanner": parser_key,
            "total_findings": len(all_findings),
            "filtered_findings": summary.total_findings,
            "unique_findings": summary.unique_findings,
            "duplicate_findings": summary.duplicate_findings,
            "cache_hits": summary.cache_hits,
            "llm_calls_needed": summary.llm_calls_needed,
            "secrets_redacted": summary.secrets_redacted,
            "truncated_findings": summary.truncated_findings,
            "estimated_input_tokens": summary.estimated_input_tokens,
            "model_name": summary.model_name,
            "prompt_version": summary.prompt_version,
            "use_cache": use_cache,
            "cache_dir": (
                self.guard.relative_display(resolved_cache_dir)
                if cache is not None and resolved_cache_dir is not None
                else None
            ),
        }

    async def triage_scan_report(
        self,
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        formats: list[str] | None = None,
        output_dir: str = "vex-output",
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Run async LLM VEX triage on a workspace report and write 0o600 report artifacts."""
        extra_secrets: list[str] = []
        try:
            validated_use_cache = _validate_bool_arg(use_cache, name="use_cache")
            validated_scanner = _validate_scanner_arg(scanner)
            resolved_path = self.guard.resolve_read_path(file_path)
            resolved_output_dir = self.guard.resolve_write_dir(output_dir)
            severity_filter = _parse_min_severity(min_severity)
            exporters = _resolve_exporters(formats)

            settings = self._settings_loader()
            if settings.llm_api_key is not None:
                raw_key = settings.llm_api_key.get_secret_value()
                if raw_key:
                    extra_secrets.append(raw_key)

            runtime_errors = settings.runtime_validation_errors()
            if runtime_errors:
                return {
                    "status": "error",
                    "error_type": "ConfigurationError",
                    "error": "LLM triage runtime configuration is incomplete.",
                    "details": runtime_errors,
                }

            cache: TriageCache | None = None
            if validated_use_cache:
                resolved_cache_dir = self.guard.resolve_write_dir(str(DEFAULT_CACHE_DIR))
                cache = TriageCache(resolved_cache_dir)

            parser_key, all_findings = self.registry.parse_file(
                resolved_path,
                scanner=validated_scanner,
            )
            filtered = _filter_by_severity(all_findings, severity_filter)
            unique_count = len(_deduplicate_findings(filtered))
            if unique_count > MAX_MCP_TRIAGE_FINDINGS:
                msg = (
                    f"Filtered report contains {unique_count} unique findings, exceeding "
                    f"the MCP triage limit of {MAX_MCP_TRIAGE_FINDINGS}."
                )
                raise ValueError(msg)

            provider = self._provider_factory(settings)
            engine = TriageEngine(settings, provider=provider, cache=cache)
            run_result = await engine.triage(filtered)

            safe_stem = sanitize_report_stem(resolved_path.stem)
            bundle = TriageReportBundle(
                target_name=safe_stem,
                scanner=parser_key,
                findings=run_result.findings,
                results=run_result.results,
                redacted_count=run_result.redacted_count,
            )
            generated_files = self._write_reports(
                bundle,
                exporters=exporters,
                output_dir=resolved_output_dir,
                report_stem=safe_stem,
            )
        except (
            WorkspaceBoundaryError,
            ParserError,
            ValidationError,
            LLMError,
            OSError,
            TypeError,
            ValueError,
        ) as exc:
            return self._error_payload(exc, extra_secrets=extra_secrets)

        response_redactor = SecretRedactor(extra_secrets=extra_secrets)
        bounded_results = run_result.results[:MAX_TRIAGE_SUMMARY_ITEMS]
        summaries: list[dict[str, Any]] = []
        for item in bounded_results:
            safe_detail, _ = response_redactor.redact_text(item.detail)
            safe_remediation = (
                response_redactor.redact_text(item.remediation)[0]
                if item.remediation is not None
                else None
            )
            summaries.append(
                {
                    "finding_id": item.finding_id,
                    "vulnerability_name": item.vulnerability_name,
                    "state": item.state.value,
                    "justification": (
                        item.justification.value if item.justification is not None else None
                    ),
                    "confidence": item.confidence,
                    "detail": safe_detail,
                    "remediation": safe_remediation,
                    "model_used": item.model_used,
                }
            )

        return {
            "status": "ok",
            "file_path": self.guard.relative_display(resolved_path),
            "detected_scanner": parser_key,
            "model_used": run_result.model_name,
            "total_findings": len(all_findings),
            "filtered_findings": len(filtered),
            "unique_findings": len(run_result.results),
            "duplicate_findings": run_result.duplicate_findings,
            "summary_counts": dict(bundle.summary_counts),
            "redaction_stats": {
                "secrets_redacted": run_result.redacted_count,
                "truncated_findings": run_result.truncated_findings,
            },
            "cache_stats": {
                "use_cache": use_cache,
                "cache_hits": run_result.cache_hits,
                "llm_calls": run_result.llm_calls,
                "failures": run_result.failures,
            },
            "token_usage": {
                "input_tokens": run_result.total_input_tokens,
                "output_tokens": run_result.total_output_tokens,
            },
            "generated_files": generated_files,
            "assessments_returned": len(summaries),
            "assessments_truncated": len(run_result.results) > len(summaries),
            "assessments": summaries,
        }

    def export_vex_assessments(
        self,
        file_path: str,
        assessments: list[dict[str, object]],
        scanner: str = "auto",
        formats: list[str] | None = None,
        output_dir: str = "vex-output",
        assessor_name: str = "mcp-agent",
    ) -> dict[str, Any]:
        """Validate agent-authored VEX assessments and export official 0o600 VEX reports."""
        try:
            validated_scanner = _validate_scanner_arg(scanner)
            resolved_path = self.guard.resolve_read_path(file_path)
            resolved_output_dir = self.guard.resolve_write_dir(output_dir)
            exporters = _resolve_exporters(formats)

            if not isinstance(assessor_name, str):
                msg = "assessor_name must be a non-empty string."
                raise ValueError(msg)
            cleaned_assessor = assessor_name.strip()
            if not cleaned_assessor or len(cleaned_assessor) > MAX_ASSESSOR_NAME_CHARS:
                msg = (
                    "assessor_name must be a non-empty string of at most "
                    f"{MAX_ASSESSOR_NAME_CHARS} characters."
                )
                raise ValueError(msg)
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_assessor):
                msg = "assessor_name must not contain control characters."
                raise ValueError(msg)

            if not isinstance(assessments, list) or not assessments:
                msg = "assessments must be a non-empty list of assessment objects."
                raise ValueError(msg)
            if len(assessments) > MAX_EXPORT_ASSESSMENTS:
                msg = (
                    f"assessments count ({len(assessments)}) exceeds maximum allowed "
                    f"limit of {MAX_EXPORT_ASSESSMENTS}."
                )
                raise ValueError(msg)

            parser_key, all_findings = self.registry.parse_file(
                resolved_path,
                scanner=validated_scanner,
            )
        except (WorkspaceBoundaryError, ParserError, OSError, TypeError, ValueError) as exc:
            return self._error_payload(exc)

        unique_findings = _deduplicate_findings(all_findings)
        by_fingerprint: dict[str, NormalizedFinding] = {
            item.fingerprint: item for item in unique_findings
        }
        by_finding_id: dict[str, list[NormalizedFinding]] = {}
        for item in unique_findings:
            by_finding_id.setdefault(item.id, []).append(item)

        paired_findings: list[NormalizedFinding] = []
        validated_results: list[TriageResult] = []
        assessed_fingerprints: set[str] = set()
        validation_errors: list[str] = []

        for idx, raw_item in enumerate(assessments):
            if not isinstance(raw_item, dict):
                validation_errors.append(f"assessments[{idx}]: must be an object/dict.")
                continue

            try:
                parsed_input = _AgentAssessmentInput.model_validate(raw_item)
            except ValidationError as exc:
                validation_errors.append(f"assessments[{idx}]: {_format_validation_error(exc)}")
                continue

            if parsed_input.fingerprint is None and parsed_input.finding_id is None:
                validation_errors.append(
                    f"assessments[{idx}]: must specify either 'finding_id' or 'fingerprint'."
                )
                continue

            matched: NormalizedFinding | None = None
            if parsed_input.fingerprint is not None:
                matched = by_fingerprint.get(parsed_input.fingerprint)
                if matched is None:
                    validation_errors.append(
                        f"assessments[{idx}]: fingerprint '{parsed_input.fingerprint}' "
                        "not found in parsed report."
                    )
                    continue
                if parsed_input.finding_id is not None and parsed_input.finding_id != matched.id:
                    validation_errors.append(
                        f"assessments[{idx}]: finding_id '{parsed_input.finding_id}' does not "
                        f"match finding '{matched.id}' for fingerprint "
                        f"'{parsed_input.fingerprint}'."
                    )
                    continue
            elif parsed_input.finding_id is not None:
                candidates = by_finding_id.get(parsed_input.finding_id)
                if not candidates:
                    validation_errors.append(
                        f"assessments[{idx}]: finding_id '{parsed_input.finding_id}' "
                        "not found in parsed report."
                    )
                    continue
                for candidate in candidates:
                    if candidate.fingerprint not in assessed_fingerprints:
                        matched = candidate
                        break
                if matched is None:
                    validation_errors.append(
                        f"assessments[{idx}]: duplicate assessment for finding_id "
                        f"'{parsed_input.finding_id}'."
                    )
                    continue

            if matched is None:  # pragma: no cover - defensive guard
                continue

            if matched.fingerprint in assessed_fingerprints:
                validation_errors.append(
                    f"assessments[{idx}]: duplicate assessment for finding '{matched.id}' "
                    f"(fingerprint '{matched.fingerprint}')."
                )
                continue

            try:
                triage_result = TriageResult(
                    finding_id=matched.id,
                    vulnerability_name=matched.title,
                    state=parsed_input.state,
                    justification=parsed_input.justification,
                    confidence=parsed_input.confidence,
                    detail=parsed_input.detail,
                    remediation=parsed_input.remediation,
                    model_used=cleaned_assessor,
                )
            except ValidationError as exc:
                validation_errors.append(f"assessments[{idx}]: {_format_validation_error(exc)}")
                continue

            assessed_fingerprints.add(matched.fingerprint)
            paired_findings.append(matched)
            validated_results.append(triage_result)

        if validation_errors:
            return {
                "status": "error",
                "error_type": "AssessmentValidationError",
                "error": (
                    f"{len(validation_errors)} assessment validation error(s); "
                    "no VEX files were written."
                ),
                "details": validation_errors,
            }

        try:
            safe_stem = sanitize_report_stem(resolved_path.stem)
            bundle = TriageReportBundle(
                target_name=safe_stem,
                scanner=parser_key,
                findings=paired_findings,
                results=validated_results,
                redacted_count=0,
            )
            generated_files = self._write_reports(
                bundle,
                exporters=exporters,
                output_dir=resolved_output_dir,
                report_stem=safe_stem,
            )
        except (WorkspaceBoundaryError, ValidationError, OSError, ValueError) as exc:
            return self._error_payload(exc)

        return {
            "status": "ok",
            "file_path": self.guard.relative_display(resolved_path),
            "detected_scanner": parser_key,
            "assessor_name": cleaned_assessor,
            "assessed_count": len(validated_results),
            "total_report_findings": len(all_findings),
            "unassessed_count": max(0, len(unique_findings) - len(validated_results)),
            "summary_counts": dict(bundle.summary_counts),
            "generated_files": generated_files,
        }


def create_mcp_server(
    *,
    workspace_root: Path | None = None,
    settings_loader: SettingsLoader | None = None,
    provider_factory: ProviderFactory | None = None,
) -> MCPServer:
    """Build and configure the FastMCP/MCPServer instance with all 5 sandboxed tools."""
    _configure_stderr_logging()
    guard = WorkspaceGuard(root=workspace_root)
    service = VexTriageMCPService(
        guard=guard,
        settings_loader=settings_loader,
        provider_factory=provider_factory,
    )

    server = MCPServer(
        MCP_SERVER_NAME,
        instructions=(
            "Security-hardened DevSecOps VEX triage server. All file reads and report writes "
            "are strictly sandboxed within the configured workspace root."
        ),
        version=__version__,
        log_level="WARNING",
    )

    @server.tool()
    def list_supported_scanners() -> dict[str, Any]:
        """List all registered scanner parsers and supported VEX export formats."""
        return service.list_supported_scanners()

    @server.tool()
    def inspect_scan_report(
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        limit: int = DEFAULT_INSPECT_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Inspect a scanner report inside the workspace with secret redaction and pagination."""
        return service.inspect_scan_report(
            file_path=file_path,
            scanner=scanner,
            min_severity=min_severity,
            limit=limit,
            offset=offset,
        )

    @server.tool()
    def preview_triage_plan(
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        cache_dir: str | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Preview deduplication, cache hits, redaction, and token budget with zero network I/O."""
        return service.preview_triage_plan(
            file_path=file_path,
            scanner=scanner,
            min_severity=min_severity,
            cache_dir=cache_dir,
            use_cache=use_cache,
        )

    @server.tool()
    async def triage_scan_report(
        file_path: str,
        scanner: str = "auto",
        min_severity: str | None = None,
        formats: list[str] | None = None,
        output_dir: str = "vex-output",
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Run configured async LLM VEX triage on a workspace report and write 0o600 VEX outputs."""
        return await service.triage_scan_report(
            file_path=file_path,
            scanner=scanner,
            min_severity=min_severity,
            formats=formats,
            output_dir=output_dir,
            use_cache=use_cache,
        )

    @server.tool()
    def export_vex_assessments(
        file_path: str,
        assessments: list[dict[str, object]],
        scanner: str = "auto",
        formats: list[str] | None = None,
        output_dir: str = "vex-output",
        assessor_name: str = "mcp-agent",
    ) -> dict[str, Any]:
        """Validate agent-authored VEX decisions and export official 0o600 VEX reports."""
        return service.export_vex_assessments(
            file_path=file_path,
            assessments=assessments,
            scanner=scanner,
            formats=formats,
            output_dir=output_dir,
            assessor_name=assessor_name,
        )

    return server


def run_stdio_server(*, workspace_root: Path | None = None) -> None:
    """Start the VEX Triage Engine MCP server over stdio without writing diagnostics to stdout."""
    _configure_stderr_logging()
    server = create_mcp_server(workspace_root=workspace_root)
    server.run(transport="stdio")
