"""Unit tests for NormalizedFinding, TriageResult, and CycloneDX v1.6 VEX enumerations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from vex_triage.models import (
    NormalizedFinding,
    Severity,
    TriageResult,
    VexJustification,
    VexState,
)


@pytest.mark.parametrize(
    ("raw_label", "expected"),
    [
        ("CRITICAL", Severity.CRITICAL),
        ("crit", Severity.CRITICAL),
        ("Fatal", Severity.CRITICAL),
        ("High", Severity.HIGH),
        ("High (Medium)", Severity.HIGH),
        ("Low (High)", Severity.LOW),
        ("MEDIUM", Severity.MEDIUM),
        ("Moderate", Severity.MEDIUM),
        ("Warning", Severity.MEDIUM),
        ("minor", Severity.LOW),
        ("Info", Severity.INFO),
        ("Informational", Severity.INFO),
        ("Information", Severity.INFO),
        ("BestPractice", Severity.INFO),
        ("best-practice", Severity.INFO),
        ("negligible", Severity.INFO),
        ("", Severity.UNKNOWN),
        ("   ", Severity.UNKNOWN),
        (None, Severity.UNKNOWN),
        ("unmapped-custom-tier", Severity.UNKNOWN),
    ],
)
def test_severity_from_raw_normalization(raw_label: str | None, expected: Severity) -> None:
    assert Severity.from_raw(raw_label) == expected


def test_official_cyclonedx_v16_vex_enums() -> None:
    expected_states = {
        "exploitable",
        "in_triage",
        "false_positive",
        "not_affected",
        "resolved",
        "resolved_with_pedigree",
    }
    assert {member.value for member in VexState} == expected_states

    expected_justifications = {
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    }
    assert {member.value for member in VexJustification} == expected_justifications


def test_normalized_finding_cwe_and_deterministic_fingerprint() -> None:
    finding_a = NormalizedFinding(
        id="CVE-2026-1001",
        title="Prototype Pollution in widget-parser",
        scanner="Trivy",
        severity="High (High)",
        description="Improperly controlled modification of object prototype attributes.",
        component="widget-parser",
        version="2.4.1",
        purl="pkg:npm/widget-parser@2.4.1",
        cwe=1321,  # type: ignore[arg-type]
        location="package-lock.json",
        evidence={"sink": "merge()", "reachable": False},
        raw_data={"ScanTimestamp": "2026-12-29T10:00:00Z"},
    )

    finding_b = NormalizedFinding(
        id="CVE-2026-1001",
        title="Prototype Pollution in widget-parser",
        scanner="trivy",
        severity=Severity.HIGH,
        component="widget-parser",
        version="2.4.1",
        purl="pkg:npm/widget-parser@2.4.1",
        cwe="cwe-1321",
        location="package-lock.json",
        evidence={"reachable": False, "sink": "merge()"},
        raw_data={"ScanTimestamp": "2026-12-29T15:30:00Z"},
    )

    assert finding_a.severity == Severity.HIGH
    assert finding_a.cwe == "CWE-1321"
    assert finding_b.cwe == "CWE-1321"
    assert len(finding_a.fingerprint) == 64
    assert finding_a.fingerprint == finding_b.fingerprint

    finding_changed = finding_a.model_copy(update={"version": "2.4.2"})
    assert finding_changed.fingerprint != finding_a.fingerprint


def test_triage_result_not_affected_allows_cyclonedx_justification() -> None:
    result = TriageResult(
        finding_id="CVE-2026-1001",
        vulnerability_name="Prototype Pollution in widget-parser",
        state=VexState.NOT_AFFECTED,
        justification=VexJustification.CODE_NOT_REACHABLE,
        confidence=0.94,
        detail="The vulnerable merge() helper is never imported or invoked in production bundles.",
        remediation=None,
        model_used="gemini-2.5-flash",
    )

    assert result.state == VexState.NOT_AFFECTED
    assert result.justification == VexJustification.CODE_NOT_REACHABLE
    assert result.analyzed_at.tzinfo == UTC


@pytest.mark.parametrize(
    "non_not_affected_state",
    [
        VexState.EXPLOITABLE,
        VexState.IN_TRIAGE,
        VexState.FALSE_POSITIVE,
        VexState.RESOLVED,
        VexState.RESOLVED_WITH_PEDIGREE,
    ],
)
def test_triage_result_rejects_justification_unless_not_affected(
    non_not_affected_state: VexState,
) -> None:
    with pytest.raises(ValidationError, match="only allowed when state is 'not_affected'"):
        TriageResult(
            finding_id="CVE-2026-2002",
            vulnerability_name="SQL Injection",
            state=non_not_affected_state,
            justification=VexJustification.PROTECTED_AT_PERIMETER,
            confidence=0.85,
            detail="WAF rule blocks SQL meta-characters.",
            model_used="gpt-4o-mini",
        )


@pytest.mark.parametrize(
    "legacy_openvex_justification",
    [
        "inline_mitigations_already_exist",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_not_present",
    ],
)
def test_triage_result_rejects_legacy_openvex_justification_codes(
    legacy_openvex_justification: str,
) -> None:
    with pytest.raises(ValidationError):
        TriageResult(
            finding_id="CVE-2026-3003",
            vulnerability_name="Legacy Mismatch Check",
            state=VexState.NOT_AFFECTED,
            justification=legacy_openvex_justification,  # type: ignore[arg-type]
            confidence=0.8,
            detail="Must reject OpenVEX strings in CycloneDX v1.6 field.",
            model_used="claude-sonnet-4-20250514",
        )


@pytest.mark.parametrize("bad_confidence", [-0.01, 1.01, 2.5])
def test_triage_result_confidence_bounds(bad_confidence: float) -> None:
    with pytest.raises(ValidationError):
        TriageResult(
            finding_id="CVE-2026-4004",
            vulnerability_name="Bounds Test",
            state=VexState.IN_TRIAGE,
            confidence=bad_confidence,
            detail="Testing confidence range enforcement.",
            model_used="gpt-4o-mini",
        )


def test_triage_result_requires_timezone_aware_datetime_and_converts_to_utc() -> None:
    naive_dt = datetime(2026, 12, 29, 12, 0, 0)  # noqa: DTZ001
    with pytest.raises(ValidationError, match="timezone-aware"):
        TriageResult(
            finding_id="CVE-2026-5005",
            vulnerability_name="Naive Timestamp Test",
            state=VexState.EXPLOITABLE,
            confidence=0.9,
            detail="Naive timestamps must be rejected.",
            model_used="gpt-4o-mini",
            analyzed_at=naive_dt,
        )

    plus_three = timezone(timedelta(hours=3))
    local_dt = datetime(2026, 12, 29, 15, 0, 0, tzinfo=plus_three)
    result = TriageResult(
        finding_id="CVE-2026-5005",
        vulnerability_name="Offset Timestamp Test",
        state=VexState.EXPLOITABLE,
        confidence=0.9,
        detail="Offset timestamps normalize cleanly to UTC.",
        model_used="gpt-4o-mini",
        analyzed_at=local_dt,
    )
    assert result.analyzed_at.tzinfo == UTC
    assert result.analyzed_at.hour == 12
