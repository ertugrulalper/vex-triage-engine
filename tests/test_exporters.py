"""Unit tests for CycloneDX v1.6, OpenVEX v0.2.0, Markdown, JSON exporters, and CLI triage."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from vex_triage import __version__
from vex_triage.cli import app
from vex_triage.exporters import (
    CYCLONEDX_TO_OPENVEX_JUSTIFICATION,
    CYCLONEDX_TO_OPENVEX_STATUS,
    OPENVEX_CONTEXT,
    CycloneDXExporter,
    JsonReportExporter,
    MarkdownExporter,
    OpenVEXExporter,
    TriageReportBundle,
)
from vex_triage.models import NormalizedFinding, Severity, TriageResult, VexJustification, VexState

runner = CliRunner()
FIXTURES_DIR = Path(__file__).parent / "fixtures"

_ENV_KEYS = (
    "LLM_PROVIDER",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_TIMEOUT_SECONDS",
    "LLM_MAX_CONCURRENCY",
    "LLM_VERIFY_TLS",
)


@pytest.fixture(autouse=True)
def clean_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate CLI tests from ambient LLM_* environment variables."""
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _sample_bundle() -> TriageReportBundle:
    now = datetime(2026, 3, 15, 12, 30, 0, tzinfo=UTC)
    findings = [
        NormalizedFinding(
            id="CVE-2026-10001",
            title="HTTP request smuggling",
            scanner="trivy",
            severity=Severity.CRITICAL,
            description="Improper header validation allows smuggling.",
            component="synthetic-http",
            version="1.2.3",
            purl="pkg:pypi/synthetic-http@1.2.3",
            cwe="CWE-444",
            location="app/requirements.txt",
            evidence={"headers": {"Authorization": "Bearer secret-should-not-export"}},
        ),
        NormalizedFinding(
            id="CVE-2026-10002",
            title="YAML alias recursion DoS",
            scanner="trivy",
            severity=Severity.HIGH,
            description="Uncontrolled recursion on untrusted YAML.",
            component="synthetic-http",
            version="1.2.3",
            purl="pkg:pypi/synthetic-http@1.2.3",
            cwe="CWE-674",
            location="app/requirements.txt",
        ),
        NormalizedFinding(
            id="ZAP-10099",
            title="Scanner heuristic noise",
            scanner="zap",
            severity=Severity.MEDIUM,
            description="False match on static health check.",
            location="https://app.example.test/health",
        ),
        NormalizedFinding(
            id="CVE-2026-10004",
            title="Patched TLS flaw",
            scanner="trivy",
            severity=Severity.LOW,
            description="Fixed in upstream rebuild.",
            component="openssl",
            version="3.1.4",
            cwe="CWE-295",
        ),
        NormalizedFinding(
            id="DS002",
            title="Container runs as root",
            scanner="trivy",
            severity=Severity.HIGH,
            description="Missing USER directive in Dockerfile.",
            location="Dockerfile:14",
        ),
    ]
    results = [
        TriageResult(
            finding_id="CVE-2026-10001",
            vulnerability_name="HTTP request smuggling",
            state=VexState.EXPLOITABLE,
            justification=None,
            confidence=0.96,
            detail="Public ingress forwards raw Transfer-Encoding headers.",
            remediation="Upgrade synthetic-http to 1.2.4 immediately.",
            model_used="gpt-4o-mini",
            analyzed_at=now,
        ),
        TriageResult(
            finding_id="CVE-2026-10002",
            vulnerability_name="YAML alias recursion DoS",
            state=VexState.NOT_AFFECTED,
            justification=VexJustification.CODE_NOT_REACHABLE,
            confidence=0.91,
            detail="Only safe_load is used on static build-time configs.",
            remediation=None,
            model_used="gpt-4o-mini",
            analyzed_at=now,
        ),
        TriageResult(
            finding_id="ZAP-10099",
            vulnerability_name="Scanner heuristic noise",
            state=VexState.FALSE_POSITIVE,
            justification=None,
            confidence=0.89,
            detail="Health endpoint returns static JSON without user input.",
            remediation=None,
            model_used="gpt-4o-mini",
            analyzed_at=now,
        ),
        TriageResult(
            finding_id="CVE-2026-10004",
            vulnerability_name="Patched TLS flaw",
            state=VexState.RESOLVED,
            justification=None,
            confidence=0.99,
            detail="Backported vendor patch verified.",
            remediation=None,
            model_used="gpt-4o-mini",
            analyzed_at=now,
        ),
        TriageResult(
            finding_id="DS002",
            vulnerability_name="Container runs as root",
            state=VexState.IN_TRIAGE,
            justification=None,
            confidence=0.0,
            detail="Automated triage failed; manual review required.",
            remediation=None,
            model_used="gpt-4o-mini",
            analyzed_at=now,
        ),
    ]
    return TriageReportBundle(
        target_name="demo-app",
        scanner="trivy",
        generated_at=now,
        findings=findings,
        results=results,
        redacted_count=3,
    )


def test_cyclonedx_v16_structure_and_rules(tmp_path: Path) -> None:
    bundle = _sample_bundle()
    exporter = CycloneDXExporter()
    out_path = exporter.write(bundle, tmp_path / exporter.default_filename("demo-app"))

    assert out_path.exists()
    if os.name == "posix":
        assert (out_path.stat().st_mode & 0o777) == 0o600

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.6"
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert doc["version"] == 1

    # CycloneDX v1.6 metadata.tools.components
    tools_components = doc["metadata"]["tools"]["components"]
    assert len(tools_components) == 1
    assert tools_components[0]["type"] == "application"
    assert tools_components[0]["name"] == "vex-triage-engine"
    assert tools_components[0]["version"] == __version__
    assert doc["metadata"]["component"]["name"] == "demo-app"

    # Components deduplicated by purl (synthetic-http appears twice -> 1 component) + openssl = 2
    assert len(doc["components"]) == 2
    purls = {comp.get("purl") for comp in doc["components"]}
    assert "pkg:pypi/synthetic-http@1.2.3" in purls

    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    assert len(vulns) == 5

    # Integer CWEs and recommendation on exploitable finding; no justification key
    v1 = vulns["CVE-2026-10001"]
    assert v1["cwes"] == [444]
    assert v1["ratings"][0]["severity"] == "critical"
    assert v1["analysis"]["state"] == "exploitable"
    assert "justification" not in v1["analysis"]
    assert v1["recommendation"] == "Upgrade synthetic-http to 1.2.4 immediately."
    assert v1["affects"] == [{"ref": "pkg:pypi/synthetic-http@1.2.3"}]

    # Justification present ONLY on not_affected
    v2 = vulns["CVE-2026-10002"]
    assert v2["analysis"]["state"] == "not_affected"
    assert v2["analysis"]["justification"] == "code_not_reachable"
    assert v2["cwes"] == [674]

    # False positive and in_triage omit justification and link to target-application
    v3 = vulns["ZAP-10099"]
    assert v3["analysis"]["state"] == "false_positive"
    assert "justification" not in v3["analysis"]
    assert v3["affects"] == [{"ref": "target-application"}]

    # No unredacted secret leaks anywhere in serialized output
    assert "secret-should-not-export" not in out_path.read_text(encoding="utf-8")


def test_openvex_v020_schema_and_mappings(tmp_path: Path) -> None:
    bundle = _sample_bundle()
    exporter = OpenVEXExporter()
    out_path = exporter.write(bundle, tmp_path / exporter.default_filename("demo-app"))

    if os.name == "posix":
        assert (out_path.stat().st_mode & 0o777) == 0o600

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["@context"] == OPENVEX_CONTEXT
    assert doc["author"] == "vex-triage-engine"
    assert doc["version"] == 1
    assert doc["tooling"] == f"vex-triage-engine/{__version__}"

    stmts = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert stmts["CVE-2026-10001"]["status"] == "affected"
    assert "action_statement" in stmts["CVE-2026-10001"]
    assert "justification" not in stmts["CVE-2026-10001"]

    assert stmts["CVE-2026-10002"]["status"] == "not_affected"
    assert stmts["CVE-2026-10002"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert "impact_statement" in stmts["CVE-2026-10002"]

    assert stmts["ZAP-10099"]["status"] == "not_affected"
    assert "impact_statement" in stmts["ZAP-10099"]

    assert stmts["CVE-2026-10004"]["status"] == "fixed"
    assert stmts["DS002"]["status"] == "under_investigation"

    # Exhaustive check that all CycloneDX enum members have OpenVEX mappings
    for state in VexState:
        assert state in CYCLONEDX_TO_OPENVEX_STATUS
    for justification in VexJustification:
        assert justification in CYCLONEDX_TO_OPENVEX_JUSTIFICATION


def test_markdown_and_json_reports_sections_and_redaction(tmp_path: Path) -> None:
    bundle = _sample_bundle()

    md_exporter = MarkdownExporter()
    md_path = md_exporter.write(bundle, tmp_path / md_exporter.default_filename("demo-app"))
    md_text = md_path.read_text(encoding="utf-8")

    assert "# VEX Triage Report: demo-app" in md_text
    assert "## Executive Summary" in md_text
    assert "## Severity x VEX State Matrix" in md_text
    assert "## Actionable / Exploitable Findings" in md_text
    assert "## Not Affected / False Positive Findings" in md_text
    assert "## In-Triage / Errors" in md_text
    assert "CVE-2026-10001" in md_text
    assert "CWE-444" in md_text
    assert "code_not_reachable" in md_text
    assert "Upgrade synthetic-http to 1.2.4 immediately." in md_text
    assert "secret-should-not-export" not in md_text

    json_exporter = JsonReportExporter()
    json_path = json_exporter.write(bundle, tmp_path / json_exporter.default_filename("demo-app"))
    raw_json = json_path.read_text(encoding="utf-8")
    assert "secret-should-not-export" not in raw_json

    data = json.loads(raw_json)
    assert data["metadata"]["target_name"] == "demo-app"
    assert data["summary"]["total_findings"] == 5
    assert data["summary"]["redacted_count"] == 3
    assert data["summary"]["by_state"]["exploitable"] == 1
    assert len(data["items"]) == 5
    assert (
        data["items"][0]["finding"]["evidence"]["headers"]["Authorization"] == "Bearer [REDACTED]"
    )

    if os.name == "posix":
        assert (md_path.stat().st_mode & 0o777) == 0o600
        assert (json_path.stat().st_mode & 0o777) == 0o600


def test_cli_triage_dry_run_sarif_and_trivy_severity_filter(tmp_path: Path) -> None:
    sarif_file = FIXTURES_DIR / "sarif_sample.sarif"
    res_sarif = runner.invoke(
        app,
        [
            "triage",
            str(sarif_file),
            "--dry-run",
            "--cache-dir",
            str(tmp_path / "cache"),
        ],
    )
    assert res_sarif.exit_code == 0, res_sarif.output
    assert "Dry-Run Summary" in res_sarif.stdout
    assert "LLM Calls Needed" in res_sarif.stdout

    trivy_file = FIXTURES_DIR / "trivy_sample.json"
    res_trivy = runner.invoke(
        app,
        [
            "triage",
            str(trivy_file),
            "--dry-run",
            "--severity",
            "high",
            "--cache-dir",
            str(tmp_path / "cache"),
        ],
    )
    assert res_trivy.exit_code == 0, res_trivy.output
    assert "Trivy" in res_trivy.stdout
    assert ">= HIGH" in res_trivy.stdout


@respx.mock
def test_cli_triage_full_run_all_formats_cache_and_fail_on_exit_code_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "openai_compat")
    monkeypatch.setenv("LLM_API_KEY", "sk-cli-e2e-secret-do-not-leak")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")

    route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "state": "exploitable",
                                    "justification": None,
                                    "confidence": 0.94,
                                    "detail": "Direct exposure confirmed in dependency graph.",
                                    "remediation": "Apply upstream security patch.",
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 180, "completion_tokens": 45},
            },
        )
    )

    trivy_file = FIXTURES_DIR / "trivy_sample.json"
    out_dir = tmp_path / "reports"
    cache_dir = tmp_path / "cache"

    # Run with --fail-on exploitable -> writes all 4 formats AND exits with code 2
    res_gate = runner.invoke(
        app,
        [
            "triage",
            str(trivy_file),
            "--severity",
            "high",
            "--format",
            "cyclonedx,openvex,markdown,json",
            "--output-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
            "--fail-on",
            "exploitable",
        ],
    )
    assert res_gate.exit_code == 2, res_gate.output
    assert route.call_count == 2  # CRITICAL CVE-2026-10001 + HIGH DS002
    assert "sk-cli-e2e-secret-do-not-leak" not in res_gate.output

    cdx_file = out_dir / "trivy_sample.cdx.json"
    openvex_file = out_dir / "trivy_sample.openvex.json"
    md_file = out_dir / "trivy_sample.md"
    json_file = out_dir / "trivy_sample.json"

    for generated in (cdx_file, openvex_file, md_file, json_file):
        assert generated.exists()
        assert "sk-cli-e2e-secret-do-not-leak" not in generated.read_text(encoding="utf-8")
        if os.name == "posix":
            assert (generated.stat().st_mode & 0o777) == 0o600

    cdx_doc = json.loads(cdx_file.read_text(encoding="utf-8"))
    assert cdx_doc["specVersion"] == "1.6"
    assert len(cdx_doc["vulnerabilities"]) == 2

    openvex_doc = json.loads(openvex_file.read_text(encoding="utf-8"))
    assert openvex_doc["@context"] == OPENVEX_CONTEXT
    assert all(s["status"] == "affected" for s in openvex_doc["statements"])

    # Second run without --fail-on hits cache completely (zero additional HTTP calls) and exits 0
    res_cached = runner.invoke(
        app,
        [
            "triage",
            str(trivy_file),
            "--severity",
            "high",
            "--format",
            "cyclonedx",
            "--output-dir",
            str(out_dir),
            "--cache-dir",
            str(cache_dir),
        ],
    )
    assert res_cached.exit_code == 0, res_cached.output
    assert route.call_count == 2
