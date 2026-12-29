"""Abstract parser contract, parser exception hierarchy, and safe normalization helpers."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any, ClassVar, Final

from vex_triage.models import NormalizedFinding

_CWE_PATTERN: Final[re.Pattern[str]] = re.compile(r"cwe[-_/:]?0*([1-9]\d*)", re.IGNORECASE)
_DEFAULT_MAX_EVIDENCE_STR_LEN: Final[int] = 2000
_TRUNCATION_SUFFIX: Final[str] = "... [truncated]"


class ParserError(Exception):
    """Base exception for all scanner report parsing failures."""


class UnsupportedFormatError(ParserError):
    """Raised when a report does not match any supported or requested scanner schema."""


class ReportLoadError(ParserError):
    """Raised when a report file cannot be read, exceeds size limits, or is malformed."""


class BaseParser(ABC):
    """Abstract base class for scanner-specific vulnerability report parsers."""

    name: ClassVar[str]
    display_name: ClassVar[str]
    description: ClassVar[str]
    supported_extensions: ClassVar[tuple[str, ...]] = (".json",)

    @abstractmethod
    def can_parse(self, data: object) -> bool:
        """Return True if the decoded JSON/JSONL payload matches this scanner's schema."""

    @abstractmethod
    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse a validated scanner payload into a list of NormalizedFinding records."""


def as_dict(value: object) -> dict[str, Any] | None:
    """Return the value as a string-keyed dictionary when applicable, else None."""
    if isinstance(value, dict):
        return value
    return None


def as_list(value: object) -> list[Any]:
    """Return the value as a list when applicable, otherwise an empty list."""
    if isinstance(value, list):
        return value
    return []


def clean_str(value: object) -> str | None:
    """Return a stripped non-empty string if value is a str, otherwise None."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped else None


def stringify(value: object) -> str | None:
    """Convert a string or non-boolean numeric scalar to a stripped string, else None."""
    if isinstance(value, str):
        return clean_str(value)
    if isinstance(value, int | float) and not isinstance(value, bool):
        return str(value)
    return None


def truncate_text(text: str, *, max_length: int = _DEFAULT_MAX_EVIDENCE_STR_LEN) -> str:
    """Safely bound long text fields to keep evidence payloads concise."""
    if max_length <= 0 or len(text) <= max_length:
        return text
    cutoff = max(0, max_length - len(_TRUNCATION_SUFFIX))
    return f"{text[:cutoff]}{_TRUNCATION_SUFFIX}"


def extract_cwe(value: object) -> str | None:
    """Extract and normalize a valid positive CWE identifier (e.g., 'CWE-79') from raw data."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.isdigit():
            numeric = int(stripped)
            return f"CWE-{numeric}" if numeric > 0 else None
        match = _CWE_PATTERN.search(stripped)
        if match is not None:
            return f"CWE-{match.group(1)}"
    return None


def extract_first_cwe(value: object) -> str | None:
    """Extract the first valid CWE identifier from a scalar value or iterable of candidates."""
    if isinstance(value, list | tuple | set):
        for item in value:
            found = extract_cwe(item)
            if found is not None:
                return found
        return None
    return extract_cwe(value)


def _sanitize_evidence_value(value: object, *, max_str_length: int, depth: int) -> Any:
    """Recursively prune empty values and truncate overly long strings for evidence storage."""
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        return truncate_text(stripped, max_length=max_str_length)
    if isinstance(value, bool | int | float):
        return value
    if depth >= 4:
        return truncate_text(str(value), max_length=max_str_length)
    if isinstance(value, list):
        cleaned_list = [
            sanitized
            for item in value
            if (
                sanitized := _sanitize_evidence_value(
                    item,
                    max_str_length=max_str_length,
                    depth=depth + 1,
                )
            )
            is not None
        ]
        return cleaned_list or None
    if isinstance(value, dict):
        cleaned_dict: dict[str, Any] = {}
        for key, raw_val in value.items():
            sanitized = _sanitize_evidence_value(
                raw_val,
                max_str_length=max_str_length,
                depth=depth + 1,
            )
            if sanitized is not None:
                cleaned_dict[str(key)] = sanitized
        return cleaned_dict or None
    return truncate_text(str(value), max_length=max_str_length)


def compact_evidence(
    mapping: dict[str, Any],
    *,
    max_str_length: int = _DEFAULT_MAX_EVIDENCE_STR_LEN,
) -> dict[str, Any] | None:
    """Prune empty fields and bound long strings in a structured evidence dictionary."""
    sanitized = _sanitize_evidence_value(
        mapping,
        max_str_length=max_str_length,
        depth=0,
    )
    if isinstance(sanitized, dict) and sanitized:
        return sanitized
    return None


def normalize_raw_data(value: object) -> dict[str, Any]:
    """Return a shallow dictionary copy of a scanner finding entry for raw_data preservation."""
    if isinstance(value, dict):
        return dict(value)
    return {}
