"""Strict Pydantic v2 domain models and official CycloneDX v1.6 VEX enumerations."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SEVERITY_ALIASES: Final[dict[str, str]] = {
    "critical": "critical",
    "crit": "critical",
    "fatal": "critical",
    "high": "high",
    "important": "high",
    "error": "high",
    "medium": "medium",
    "moderate": "medium",
    "med": "medium",
    "warning": "medium",
    "warn": "medium",
    "low": "low",
    "minor": "low",
    "info": "info",
    "informational": "info",
    "information": "info",
    "bestpractice": "info",
    "best_practice": "info",
    "best practice": "info",
    "note": "info",
    "none": "info",
    "negligible": "info",
    "unknown": "unknown",
}


class Severity(StrEnum):
    """Normalized vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_raw(cls, raw: str | None) -> Severity:
        """Normalize heterogeneous scanner severity labels into a standard Severity."""
        if raw is None:
            return cls.UNKNOWN

        cleaned = raw.strip().lower()
        if not cleaned:
            return cls.UNKNOWN

        # Handle composite labels such as OWASP ZAP's "Low (High)" risk/confidence format.
        primary_token = cleaned.split("(", maxsplit=1)[0].strip()
        normalized_token = primary_token.replace("-", "_")

        mapped = _SEVERITY_ALIASES.get(normalized_token)
        if mapped is not None:
            return cls(mapped)

        return cls.UNKNOWN


class VexState(StrEnum):
    """Official CycloneDX v1.6 impactAnalysisState enumeration."""

    EXPLOITABLE = "exploitable"
    IN_TRIAGE = "in_triage"
    FALSE_POSITIVE = "false_positive"
    NOT_AFFECTED = "not_affected"
    RESOLVED = "resolved"
    RESOLVED_WITH_PEDIGREE = "resolved_with_pedigree"


class VexJustification(StrEnum):
    """Official CycloneDX v1.6 impactAnalysisJustification enumeration."""

    CODE_NOT_PRESENT = "code_not_present"
    CODE_NOT_REACHABLE = "code_not_reachable"
    REQUIRES_CONFIGURATION = "requires_configuration"
    REQUIRES_DEPENDENCY = "requires_dependency"
    REQUIRES_ENVIRONMENT = "requires_environment"
    PROTECTED_BY_COMPILER = "protected_by_compiler"
    PROTECTED_AT_RUNTIME = "protected_at_runtime"
    PROTECTED_AT_PERIMETER = "protected_at_perimeter"
    PROTECTED_BY_MITIGATING_CONTROL = "protected_by_mitigating_control"


class NormalizedFinding(BaseModel):
    """Scanner-agnostic representation of a DAST or SCA security finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(..., min_length=1, description="Scanner or advisory identifier (e.g., CVE ID).")
    title: str = Field(..., min_length=1, description="Human-readable finding title.")
    scanner: str = Field(..., min_length=1, description="Originating scanner name (e.g., Trivy).")
    severity: Severity = Field(
        default=Severity.UNKNOWN,
        description="Normalized finding severity.",
    )
    description: str | None = Field(
        default=None,
        description="Detailed vulnerability summary or advisory description.",
    )
    component: str | None = Field(
        default=None,
        description="Affected package, module, or service name.",
    )
    version: str | None = Field(
        default=None,
        description="Installed version of the affected component.",
    )
    purl: str | None = Field(
        default=None,
        description="Package URL (pURL) identifying the software package.",
    )
    cwe: str | None = Field(
        default=None,
        description="Normalized CWE identifier (e.g., 'CWE-79').",
    )
    location: str | None = Field(
        default=None,
        description="Target URL, file path, or file:line coordinate.",
    )
    evidence: dict[str, Any] | str | None = Field(
        default=None,
        description="Supporting HTTP request/response trace, snippet, or structured proof.",
    )
    raw_data: dict[str, Any] = Field(
        default_factory=dict,
        description="Original scanner finding payload preserved for deep LLM inspection.",
    )

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value: Any) -> Severity:
        if isinstance(value, Severity):
            return value
        if value is None or isinstance(value, str):
            return Severity.from_raw(value)
        msg = f"Expected Severity or str, got {type(value).__name__}."
        raise ValueError(msg)

    @field_validator("cwe", mode="before")
    @classmethod
    def _normalize_cwe(cls, value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, int):
            return f"CWE-{value}"
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if stripped.isdigit():
                return f"CWE-{stripped}"
            if stripped.lower().startswith("cwe-"):
                suffix = stripped[4:].strip()
                return f"CWE-{suffix}" if suffix else None
            return stripped
        msg = f"Expected CWE str or int, got {type(value).__name__}."
        raise ValueError(msg)

    def compute_fingerprint(self) -> str:
        """Compute a deterministic SHA-256 hex digest for deduplication and caching."""
        canonical_payload = {
            "scanner": self.scanner.lower(),
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "component": self.component,
            "version": self.version,
            "purl": self.purl,
            "cwe": self.cwe,
            "location": self.location,
            "evidence": self.evidence,
        }
        serialized = json.dumps(
            canonical_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @property
    def fingerprint(self) -> str:
        """Deterministic SHA-256 fingerprint for caching and finding deduplication."""
        return self.compute_fingerprint()


class TriageResult(BaseModel):
    """Validated VEX triage decision produced for a single normalized finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str = Field(..., min_length=1, description="Identifier of the triaged finding.")
    vulnerability_name: str = Field(..., min_length=1, description="Vulnerability title or name.")
    state: VexState = Field(..., description="Official CycloneDX v1.6 analysis state.")
    justification: VexJustification | None = Field(
        default=None,
        description="CycloneDX v1.6 justification (permitted solely when state is 'not_affected').",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Model confidence score in the range [0.0, 1.0].",
    )
    detail: str = Field(
        ...,
        min_length=1,
        description="Technical analysis statement explaining the exploitability verdict.",
    )
    remediation: str | None = Field(
        default=None,
        description="Actionable remediation guidance when applicable.",
    )
    model_used: str = Field(
        ...,
        min_length=1,
        description="Identifier of the LLM that produced this triage result.",
    )
    analyzed_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Timezone-aware UTC timestamp when triage completed.",
    )

    @field_validator("analyzed_at")
    @classmethod
    def _ensure_timezone_aware_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            msg = "analyzed_at must be a timezone-aware datetime."
            raise ValueError(msg)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _validate_justification_state(self) -> TriageResult:
        if self.justification is not None and self.state != VexState.NOT_AFFECTED:
            msg = (
                f"VEX justification '{self.justification.value}' is only allowed when "
                f"state is '{VexState.NOT_AFFECTED.value}', got '{self.state.value}'."
            )
            raise ValueError(msg)
        return self
