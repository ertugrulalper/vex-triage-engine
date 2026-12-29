"""Shared exporter contract, report bundle model, and secure 0o600 file writing."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vex_triage import __version__
from vex_triage.engine.redactor import SecretRedactor
from vex_triage.fsutil import write_private_file
from vex_triage.models import NormalizedFinding, Severity, TriageResult, VexState

_UNSAFE_FILENAME_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9_.-]")
_DOT_RUN_RE: Final[re.Pattern[str]] = re.compile(r"\.{2,}")
_MAX_STEM_CHARS: Final[int] = 100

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


def sanitize_report_stem(stem: str, *, fallback: str = "vex-report") -> str:
    """Sanitize an untrusted report stem into a safe, traversal-free single filename stem."""
    cleaned = _UNSAFE_FILENAME_CHARS_RE.sub("_", stem.strip())
    cleaned = _DOT_RUN_RE.sub("_", cleaned).strip("._-")[:_MAX_STEM_CHARS].strip("._-")
    if not cleaned:
        return fallback
    return cleaned


def write_secure_file(path: Path, content: str) -> Path:
    """Write a text file atomically with ``0o600`` permissions applied at creation time.

    Symlink, directory, non-regular-file, and symlinked-parent targets are rejected; the
    temporary file is created exclusively in the target directory so no permissive-mode
    window exists.
    """
    return write_private_file(path, content, nofollow_parent=True)


class BaseExporter(ABC):
    """Abstract base class for all VEX and triage report exporters."""

    format_name: ClassVar[str]
    file_extension: ClassVar[str]
    media_type: ClassVar[str]

    def default_filename(self, stem: str = "vex-report") -> str:
        """Build a clean output filename for this exporter using the given stem."""
        safe_stem = sanitize_report_stem(stem)
        return f"{safe_stem}{self.file_extension}"

    @abstractmethod
    def render(self, bundle: TriageReportBundle) -> str:
        """Render the TriageReportBundle to a serialized string."""

    def write(self, bundle: TriageReportBundle, output_path: Path) -> Path:
        """Render and atomically write the report with 0o600 POSIX permissions."""
        rendered = self.render(bundle)
        return write_secure_file(output_path, rendered)
