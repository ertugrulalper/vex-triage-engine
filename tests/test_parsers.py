"""Unit and CLI tests for the multi-scanner plugin architecture and report parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vex_triage.cli import app
from vex_triage.models import Severity
from vex_triage.parsers import (
    InvictiParser,
    NucleiParser,
    ParserError,
    ParserRegistry,
    ReportLoadError,
    UnsupportedFormatError,
    create_default_registry,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_default_registry_priority_order() -> None:
    registry = create_default_registry()
    keys = [parser.name for parser in registry.list_parsers()]
    assert keys == ["sarif", "trivy", "zap", "grype", "nuclei", "invicti"]


@pytest.mark.parametrize(
    ("fixture_name", "expected_parser", "expected_count"),
    [
        ("sarif_sample.sarif", "sarif", 4),
        ("trivy_sample.json", "trivy", 3),
        ("zap_sample.json", "zap", 2),
        ("invicti_dict_sample.json", "invicti", 1),
        ("invicti_list_sample.json", "invicti", 1),
        ("nuclei_sample.jsonl", "nuclei", 3),
        ("grype_sample.json", "grype", 2),
    ],
)
def test_auto_detection_for_all_fixtures(
    fixture_name: str,
    expected_parser: str,
    expected_count: int,
) -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / fixture_name)

    assert parser_key == expected_parser
    assert len(findings) == expected_count


def test_sarif_parser_extracts_rules_extensions_severity_cwe_and_locations() -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / "sarif_sample.sarif")

    assert parser_key == "sarif"
    assert len(findings) == 4

    sqli, xss, weak_hash, debug_note = findings

    # CVSS 9.1 -> CRITICAL, CWE from external/cwe/cwe-089 -> CWE-89
    assert sqli.id == "py/sql-injection"
    assert sqli.scanner == "sarif:codeql"
    assert sqli.severity == Severity.CRITICAL
    assert sqli.cwe == "CWE-89"
    assert sqli.location == "src/api/orders.py:42"
    assert isinstance(sqli.evidence, dict)
    assert "cursor.execute" in str(sqli.evidence["snippet"])
    assert sqli.evidence["partial_fingerprints"] == {"primaryLocationLineHash": "1111aaaa2222bbbb"}

    # Extension rule with CVSS 7.5 -> HIGH, CWE-79
    assert xss.id == "custom/reflected-xss"
    assert xss.severity == Severity.HIGH
    assert xss.cwe == "CWE-79"
    assert xss.location == "src/web/search.py:19"

    # Rule defaultConfiguration.level "warning" -> MEDIUM, CWE-327
    assert weak_hash.id == "py/weak-hash"
    assert weak_hash.severity == Severity.MEDIUM
    assert weak_hash.cwe == "CWE-327"
    assert weak_hash.location == "src/utils/checksum.py:12"

    # SARIF level "note" -> LOW
    assert debug_note.id == "py/debug-note"
    assert debug_note.severity == Severity.LOW
    assert debug_note.location == "src/web/dev.py:7"


def test_trivy_parser_handles_null_vulnerabilities_purls_and_misconfigurations() -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / "trivy_sample.json")

    assert parser_key == "trivy"
    assert len(findings) == 3

    http_cve, yaml_cve, dockerfile_misconf = findings

    assert http_cve.id == "CVE-2026-10001"
    assert http_cve.severity == Severity.CRITICAL
    assert http_cve.component == "synthetic-http"
    assert http_cve.version == "1.2.3"
    assert http_cve.purl == "pkg:pypi/synthetic-http@1.2.3"
    assert http_cve.cwe == "CWE-444"
    assert http_cve.location == "app/requirements.txt"
    assert isinstance(http_cve.evidence, dict)
    assert http_cve.evidence["fixed_version"] == "1.2.4"
    assert http_cve.evidence["status"] == "fixed"

    # Null Title falls back to PkgName
    assert yaml_cve.id == "CVE-2026-10002"
    assert yaml_cve.title == "synthetic-yaml"
    assert yaml_cve.severity == Severity.MEDIUM
    assert yaml_cve.cwe is None

    # Failed misconfiguration parsed; PASS misconfiguration skipped
    assert dockerfile_misconf.id == "DS002"
    assert dockerfile_misconf.severity == Severity.HIGH
    assert dockerfile_misconf.location == "Dockerfile:14"


def test_zap_parser_extracts_riskdesc_cwe_and_bounded_instances() -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / "zap_sample.json")

    assert parser_key == "zap"
    assert len(findings) == 2

    xss, csp = findings
    assert xss.id == "40012"
    assert xss.title == "Cross Site Scripting (Reflected)"
    assert xss.severity == Severity.HIGH
    assert xss.cwe == "CWE-79"
    assert xss.location == "https://app.example.test/search?q=test"
    assert isinstance(xss.evidence, dict)
    assert xss.evidence["instance_count"] == 2
    assert len(xss.evidence["instances"]) == 2
    assert xss.evidence["solution"] is not None

    # cweid "-1" is normalized to None
    assert csp.id == "10038"
    assert csp.severity == Severity.MEDIUM
    assert csp.cwe is None


def test_invicti_parser_supports_dict_and_strict_list_formats() -> None:
    registry = create_default_registry()

    dict_key, dict_findings = registry.parse_file(FIXTURES_DIR / "invicti_dict_sample.json")
    assert dict_key == "invicti"
    assert len(dict_findings) == 1
    sqli = dict_findings[0]
    assert sqli.id == "INV-SQLI-001"
    assert sqli.title == "SQL Injection"
    assert sqli.severity == Severity.CRITICAL
    assert sqli.cwe == "CWE-89"
    assert sqli.location == "https://portal.example.test/api/v1/reports?id=42"
    assert isinstance(sqli.evidence, dict)
    assert "http_request" in sqli.evidence
    assert "http_response" in sqli.evidence
    assert "proof_of_concept" in sqli.evidence

    list_key, list_findings = registry.parse_file(FIXTURES_DIR / "invicti_list_sample.json")
    assert list_key == "invicti"
    assert len(list_findings) == 1
    ssrf = list_findings[0]
    assert ssrf.id == "INV-SSRF-002"
    assert ssrf.severity == Severity.HIGH
    assert ssrf.cwe == "CWE-918"
    assert ssrf.description is not None and "arbitrary internal URLs" in ssrf.description


def test_invicti_rejects_empty_and_arbitrary_json_arrays() -> None:
    parser = InvictiParser()
    registry = create_default_registry()

    invalid_arrays: list[object] = [
        [],
        ["not", "dicts"],
        [{"foo": "bar"}],
        [{"Name": "Generic Alert", "Severity": "High"}],
    ]
    for payload in invalid_arrays:
        assert parser.can_parse(payload) is False
        with pytest.raises(UnsupportedFormatError):
            registry.detect_parser(payload)


def test_nuclei_parser_supports_jsonl_json_list_and_single_object() -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / "nuclei_sample.jsonl")

    assert parser_key == "nuclei"
    assert len(findings) == 3

    cve_finding, metrics_finding, tls_finding = findings

    assert cve_finding.id == "CVE-2026-20001"
    assert cve_finding.severity == Severity.CRITICAL
    assert cve_finding.cwe == "CWE-22"
    assert cve_finding.location == (
        "https://gateway.example.test/static/..%2f..%2fetc/synthetic.conf"
    )
    assert isinstance(cve_finding.evidence, dict)
    assert cve_finding.evidence["matcher_name"] == "synthetic-marker"
    assert cve_finding.evidence["extracted_results"] == ["synthetic_config_ok"]
    assert "curl_command" in cve_finding.evidence

    # Fallback to template-id and host
    assert metrics_finding.id == "exposed-metrics-endpoint"
    assert metrics_finding.severity == Severity.MEDIUM
    assert metrics_finding.cwe == "CWE-200"
    assert metrics_finding.location == "https://metrics.example.test:9090"

    # templateID camelCase variant
    assert tls_finding.id == "tls-version-check"
    assert tls_finding.severity == Severity.INFO

    # Single-object Nuclei payload (e.g., 1-line JSONL file)
    single_payload = {
        "template-id": "single-check",
        "info": {"name": "Single Check", "severity": "low"},
        "host": "https://single.example.test",
    }
    assert NucleiParser().can_parse(single_payload) is True
    key_single, single_findings = registry.parse_data(single_payload)
    assert key_single == "nuclei"
    assert len(single_findings) == 1
    assert single_findings[0].id == "single-check"


def test_grype_parser_extracts_artifact_purl_location_and_fix_versions() -> None:
    registry = create_default_registry()
    parser_key, findings = registry.parse_file(FIXTURES_DIR / "grype_sample.json")

    assert parser_key == "grype"
    assert len(findings) == 2

    tls_finding, zlib_finding = findings

    assert tls_finding.id == "GHSA-demo-1234-5678"
    assert tls_finding.severity == Severity.HIGH
    assert tls_finding.component == "synthetic-tls"
    assert tls_finding.version == "2.4.0"
    assert tls_finding.purl == "pkg:pypi/synthetic-tls@2.4.0"
    assert tls_finding.location == (
        "/app/.venv/lib/python3.11/site-packages/synthetic_tls-2.4.0.dist-info/METADATA"
    )
    assert isinstance(tls_finding.evidence, dict)
    assert tls_finding.evidence["fix_versions"] == ["2.4.1"]
    assert tls_finding.evidence["related_vulnerabilities"][0]["id"] == "CVE-2026-30001"

    # Fallback description from relatedVulnerabilities when primary description is null
    assert zlib_finding.id == "CVE-2026-30002"
    assert zlib_finding.description == "Fallback description from related vulnerability record."


def test_explicit_scanner_override_and_mismatch_errors() -> None:
    registry = create_default_registry()

    # Valid explicit scanner
    key, findings = registry.parse_file(FIXTURES_DIR / "trivy_sample.json", scanner="trivy")
    assert key == "trivy"
    assert len(findings) == 3

    # Schema mismatch raises UnsupportedFormatError (subclass of ParserError)
    with pytest.raises(UnsupportedFormatError):
        registry.parse_file(FIXTURES_DIR / "trivy_sample.json", scanner="sarif")

    # Unknown scanner raises ParserError
    with pytest.raises(ParserError, match="Unknown scanner parser"):
        registry.parse_file(FIXTURES_DIR / "trivy_sample.json", scanner="nonexistent")


def test_error_handling_for_unrecognized_malformed_and_oversized_reports(
    tmp_path: Path,
) -> None:
    registry = create_default_registry()

    # Unrecognized valid JSON -> UnsupportedFormatError
    unrecognized = tmp_path / "unknown.json"
    unrecognized.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    with pytest.raises(UnsupportedFormatError):
        registry.parse_file(unrecognized)

    # Malformed JSON -> ReportLoadError
    malformed = tmp_path / "broken.json"
    malformed.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ReportLoadError):
        registry.parse_file(malformed)

    # Empty file -> ReportLoadError
    empty = tmp_path / "empty.json"
    empty.write_text("   \n", encoding="utf-8")
    with pytest.raises(ReportLoadError):
        registry.parse_file(empty)

    # Missing file -> ReportLoadError
    with pytest.raises(ReportLoadError):
        registry.parse_file(tmp_path / "does_not_exist.json")

    # Oversized file guard triggers before reading into memory
    strict_registry = ParserRegistry(max_file_size_bytes=64)
    oversized = tmp_path / "oversized.json"
    oversized.write_text(" " * 128, encoding="utf-8")
    with pytest.raises(ReportLoadError, match="exceeds maximum allowed size"):
        strict_registry.parse_file(oversized)


def test_finding_fingerprints_are_deterministic() -> None:
    registry = create_default_registry()
    _, first_run = registry.parse_file(FIXTURES_DIR / "sarif_sample.sarif")
    _, second_run = registry.parse_file(FIXTURES_DIR / "sarif_sample.sarif")

    first_fps = [item.fingerprint for item in first_run]
    second_fps = [item.fingerprint for item in second_run]
    assert first_fps == second_fps
    assert len(set(first_fps)) == len(first_fps)


def test_cli_parsers_command_lists_all_registered_scanners() -> None:
    result = runner.invoke(app, ["parsers"])
    assert result.exit_code == 0
    for expected in ("sarif", "trivy", "zap", "grype", "nuclei", "invicti"):
        assert expected in result.stdout


def test_cli_inspect_table_severity_filter_and_json_output() -> None:
    sarif_path = str(FIXTURES_DIR / "sarif_sample.sarif")

    # Rich summary table output
    res_table = runner.invoke(app, ["inspect", sarif_path])
    assert res_table.exit_code == 0
    assert "SARIF v2.1.0" in res_table.stdout
    assert "py/sql-injection" in res_table.stdout

    # JSON output with --severity high filter (only CRITICAL + HIGH = 2 of 4 findings)
    res_json = runner.invoke(app, ["inspect", sarif_path, "--severity", "high", "--json"])
    assert res_json.exit_code == 0
    payload = json.loads(res_json.stdout)
    assert payload["parser"] == "sarif"
    assert payload["total_findings"] == 4
    assert payload["filtered_findings"] == 2
    assert {item["severity"] for item in payload["findings"]} == {"critical", "high"}

    # Mismatched explicit --scanner exits with non-zero status
    res_err = runner.invoke(app, ["inspect", sarif_path, "--scanner", "trivy"])
    assert res_err.exit_code == 1
    assert "Parse error" in res_err.output
