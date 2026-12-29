"""Shared exporter contract, report bundle model, and secure 0o600 file writing."""

from __future__ import annotations

import os
import uuid
from abc import ABC, abstractmethod
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vex_triage import __version__
from vex_triage.engine.redactor import SecretRedactor
from vex_triage.models import NormalizedFinding, Severity, TriageResult, VexState

_REPORT_SECRET_REDACTOR = SecretRedactor(
    max_field_chars=1_000_000,
    max_total_chars=10_000_000,
)


def iso_utc(value: datetime) -> str:
    """Format a timezone-aware datetime as an RFC 3339 UTC timestamp ending in 'Z'."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def sanitize_finding_for_report(finding: NormalizedFinding) -> NormalizedFinding:
    """Return a deep copy of a finding with all embedded secrets scrubbed for safe export."""
    return _REPORT_SECRET_REDACTOR.redact_finding(finding).finding


def sanitize_text_for_report(text: str) -> str:
    """Scrub any accidental secrets from free-form text before exporting to reports."""
    cleaned, _ = _REPORT_SECRET_REDACTOR.redact_text(text)
    return cleaned


class TriageReportBundle(BaseModel):
    """Aggregated immutable bundle consumed by all VEX and summary report exporters."""

    model_config = ConfigDict(extra="forbid")

    target_name: str = Field(..., min_length=1, description="Name of the scanned target or report.")
    scanner: str = Field(..., min_length=1, description="Originating scanner identifier.")
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Timezone-aware UTC generation timestamp.",
    )
    tool_version: str = Field(
        default=__version__,
        min_length=1,
        description="Version of vex-triage-engine that generated the report.",
    )
    findings: list[NormalizedFinding] = Field(
        default_factory=list,
        description="Normalized findings in report order.",
    )
    results: list[TriageResult] = Field(
        default_factory=list,
        description="Validated TriageResult items aligned 1:1 with findings.",
    )
    redacted_count: int = Field(
        default=0,
        ge=0,
        description="Total secret items scrubbed before LLM egress.",
    )
    summary_counts: dict[str, int] = Field(
        default_factory=dict,
        description="Summary counts keyed by VexState value plus 'total'.",
    )

    @field_validator("generated_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            msg = "generated_at must be a timezone-aware datetime."
            raise ValueError(msg)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _validate_alignment_and_summary(self) -> TriageReportBundle:
        if len(self.findings) != len(self.results):
            msg = (
                f"findings ({len(self.findings)}) and results ({len(self.results)}) "
                "must have equal length."
            )
            raise ValueError(msg)

        if not self.summary_counts:
            counts = Counter(item.state.value for item in self.results)
            self.summary_counts = {
                "total": len(self.results),
                **{state.value: counts.get(state.value, 0) for state in VexState},
            }
        return self

    def pairs(self) -> list[tuple[NormalizedFinding, TriageResult]]:
        """Return findings paired 1:1 with their corresponding triage results."""
        return list(zip(self.findings, self.results, strict=True))

    def state_counts(self) -> dict[VexState, int]:
        """Return finding counts keyed by VexState."""
        counts = Counter(item.state for item in self.results)
        return {state: counts.get(state, 0) for state in VexState}

    def severity_counts(self) -> dict[Severity, int]:
        """Return finding counts keyed by Severity."""
        counts = Counter(item.severity for item in self.findings)
        return {sev: counts.get(sev, 0) for sev in Severity}


def write_secure_file(path: Path, content: str) -> Path:
    """Write a text file atomically with restrictive 0o600 permissions on POSIX."""
    raw = str(path)
    if "\x00" in raw or not raw.strip():
        msg = "Output file path is invalid."
        raise ValueError(msg)

    if path.exists():
        if path.is_symlink():
            msg = f"Refusing to write through symlink: '{path}'."
            raise ValueError(msg)
        if path.is_dir():
            msg = f"Output path is a directory, not a file: '{path}'."
            raise ValueError(msg)

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)

    tmp_path = parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
        if os.name == "posix":
            tmp_path.chmod(0o600)
        tmp_path.replace(path)
        if os.name == "posix":
            path.chmod(0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return path


class BaseExporter(ABC):
    """Abstract base class for all VEX and triage report exporters."""

    format_name: ClassVar[str]
    file_extension: ClassVar[str]
    media_type: ClassVar[str]

    def default_filename(self, stem: str = "vex-report") -> str:
        """Build a clean output filename for this exporter using the given stem."""
        safe_stem = "".join(
            ch if (ch.isalnum() or ch in {"-", "_", "."}) else "_" for ch in stem.strip()
        ).strip(".")
        if not safe_stem:
            safe_stem = "vex-report"
        return f"{safe_stem}{self.file_extension}"

    @abstractmethod
    def render(self, bundle: TriageReportBundle) -> str:
        """Render the TriageReportBundle to a serialized string."""

    def write(self, bundle: TriageReportBundle, output_path: Path) -> Path:
        """Render and atomically write the report with 0o600 POSIX permissions."""
        rendered = self.render(bundle)
        return write_secure_file(output_path, rendered)
