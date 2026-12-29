"""Unit tests for Phase 4: WorkspaceGuard, 5 MCP tools, stdout hygiene, and CLI commands."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
from typing import Any, ClassVar

import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from vex_triage.cli import app
from vex_triage.config import ProviderName, TriageSettings
from vex_triage.engine import PROMPT_VERSION, TriageCache
from vex_triage.mcp import (
    WORKSPACE_ROOT_ENV_VAR,
    VexTriageMCPService,
    WorkspaceBoundaryError,
    WorkspaceGuard,
    create_mcp_server,
)
from vex_triage.models import TriageResult, VexJustification, VexState
from vex_triage.parsers import create_default_registry
from vex_triage.providers import BaseLLMProvider, LLMResponse

FIXTURES_DIR = Path(__file__).parent / "fixtures"
TRIVY_FIXTURE = FIXTURES_DIR / "trivy_sample.json"


class _StubAsyncLLMProvider(BaseLLMProvider):
    """Deterministic async mock LLM provider for MCP triage tests."""

    provider_name: ClassVar[ProviderName] = ProviderName.OPENAI_COMPAT

    def __init__(self, settings: TriageSettings) -> None:
        super().__init__(settings)
        self.call_count = 0

    async def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMResponse:
        _ = (system_prompt, json_mode, json_schema, temperature, max_tokens)
        self.call_count += 1
        if "CVE-2026-10001" in user_prompt:
            payload = {
                "state": "exploitable",
                "justification": None,
                "confidence": 0.94,
                "detail": "Public HTTP parser directly processes untrusted headers.",
                "remediation": "Upgrade synthetic-http to 1.2.4.",
            }
        else:
            payload = {
                "state": "not_affected",
                "justification": "code_not_reachable",
                "confidence": 0.88,
                "detail": "Vulnerable path is unreachable in production deployment.",
                "remediation": None,
            }
        return LLMResponse(
            content=json.dumps(payload),
            model=self.settings.llm_model,
            provider=self.provider_name,
            input_tokens=150,
            output_tokens=60,
        )


def _copy_trivy_into_workspace(workspace: Path, rel_name: str = "reports/trivy.json") -> Path:
    target = workspace / rel_name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(TRIVY_FIXTURE, target)
    return target


# ---------------------------------------------------------------------------
# WorkspaceGuard Tests
# ---------------------------------------------------------------------------


def test_workspace_guard_allows_valid_relative_and_inside_absolute_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    report = _copy_trivy_into_workspace(workspace)

    guard = WorkspaceGuard(root=workspace)

    resolved_rel = guard.resolve_read_path("reports/trivy.json")
    resolved_abs = guard.resolve_read_path(str(report))
    assert resolved_rel == report.resolve()
    assert resolved_abs == report.resolve()
    assert guard.relative_display(resolved_rel) == "reports/trivy.json"

    out_rel = guard.resolve_write_dir("vex-output/sub")
    out_abs = guard.resolve_write_dir(str(workspace / "vex-output" / "nested"))
    assert out_rel == (workspace / "vex-output" / "sub").resolve(strict=False)
    assert out_abs == (workspace / "vex-output" / "nested").resolve(strict=False)


def test_workspace_guard_rejects_traversal_outside_abs_null_bytes_and_non_files(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    secret_file = outside / "secret.json"
    secret_file.write_text('{"secret": true}', encoding="utf-8")

    guard = WorkspaceGuard(root=workspace)

    # Empty, whitespace, null bytes
    for bad in ("", "   ", "reports/trivy\x00.json"):
        with pytest.raises(WorkspaceBoundaryError):
            guard.resolve_read_path(bad)
        with pytest.raises(WorkspaceBoundaryError):
            guard.resolve_write_dir(bad)

    # Parent directory traversal
    with pytest.raises(WorkspaceBoundaryError, match="traversal"):
        guard.resolve_read_path("../outside/secret.json")
    with pytest.raises(WorkspaceBoundaryError, match="traversal"):
        guard.resolve_write_dir("../outside/out")

    # Out-of-root absolute paths
    with pytest.raises(WorkspaceBoundaryError, match="outside workspace"):
        guard.resolve_read_path(str(secret_file))
    with pytest.raises(WorkspaceBoundaryError, match="outside workspace"):
        guard.resolve_write_dir(str(outside / "out"))

    # Directory and missing file rejected for read
    subdir = workspace / "subdir"
    subdir.mkdir()
    with pytest.raises(WorkspaceBoundaryError, match="regular file"):
        guard.resolve_read_path("subdir")
    with pytest.raises(WorkspaceBoundaryError, match="not found"):
        guard.resolve_read_path("does-not-exist.json")


def test_workspace_guard_rejects_symlinks_escaping_workspace_for_read_and_write(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()

    outside_file = outside / "external.json"
    outside_file.write_text("{}", encoding="utf-8")

    file_symlink = workspace / "escape_report.json"
    file_symlink.symlink_to(outside_file)

    dir_symlink = workspace / "escape_out"
    dir_symlink.symlink_to(outside)

    guard = WorkspaceGuard(root=workspace)

    with pytest.raises(WorkspaceBoundaryError, match="outside workspace"):
        guard.resolve_read_path("escape_report.json")

    with pytest.raises(WorkspaceBoundaryError, match="outside workspace"):
        guard.resolve_write_dir("escape_out")

    with pytest.raises(WorkspaceBoundaryError, match="outside workspace"):
        guard.resolve_write_dir("escape_out/nested/newdir")


def test_workspace_guard_reads_env_var_when_root_omitted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "env-workspace"
    workspace.mkdir()
    monkeypatch.setenv(WORKSPACE_ROOT_ENV_VAR, str(workspace))

    guard = WorkspaceGuard()
    assert guard.root == workspace.resolve()


# ---------------------------------------------------------------------------
# MCP Tools Direct & Server Registration Tests
# ---------------------------------------------------------------------------


def test_mcp_tool_list_supported_scanners(tmp_path: Path) -> None:
    service = VexTriageMCPService(WorkspaceGuard(root=tmp_path))
    result = service.list_supported_scanners()

    assert result["status"] == "ok"
    scanner_keys = [item["key"] for item in result["scanners"]]
    assert len(scanner_keys) == 6
    assert set(scanner_keys) == {"sarif", "trivy", "zap", "grype", "nuclei", "invicti"}
    for entry in result["scanners"]:
        assert entry["display_name"]
        assert isinstance(entry["supported_extensions"], list)
        assert entry["description"]

    assert result["export_formats"] == ["cyclonedx", "openvex", "markdown", "json"]


def test_mcp_tool_inspect_scan_report_filtering_pagination_and_secret_redaction(
    tmp_path: Path,
) -> None:
    _copy_trivy_into_workspace(tmp_path, "reports/trivy.json")
    service = VexTriageMCPService(WorkspaceGuard(root=tmp_path))

    # Full inspect with severity filtering and pagination
    page_1 = service.inspect_scan_report(
        "reports/trivy.json",
        min_severity="high",
        limit=1,
        offset=0,
    )
    assert page_1["status"] == "ok"
    assert page_1["detected_scanner"] == "trivy"
    assert page_1["total_findings"] == 3
    assert page_1["filtered_findings"] == 2
    assert page_1["returned_count"] == 1
    assert page_1["has_more"] is True
    assert page_1["findings"][0]["id"] == "CVE-2026-10001"
    assert page_1["findings"][0]["severity"] == "critical"
    assert len(page_1["findings"][0]["fingerprint"]) == 64

    page_2 = service.inspect_scan_report(
        "reports/trivy.json",
        min_severity="high",
        limit=1,
        offset=1,
    )
    assert page_2["status"] == "ok"
    assert page_2["returned_count"] == 1
    assert page_2["has_more"] is False
    assert page_2["findings"][0]["id"] == "DS002"

    # Clamping limit bounds
    clamped = service.inspect_scan_report("reports/trivy.json", limit=999)
    assert clamped["limit"] == 200

    # Secret redaction in a synthetic ZAP report with Bearer token, Cookie, and API key
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart99"
    raw_sk = "sk-live-secret-mcp-token-abcdef123456"
    raw_cookie = "JSESSIONID=supersecretcookievalue999"
    zap_payload = {
        "@version": "2.14.0",
        "site": [
            {
                "@name": "https://app.example.test",
                "alerts": [
                    {
                        "pluginid": "10021",
                        "alert": "X-Content-Type-Options Header Missing",
                        "riskdesc": "High (Medium)",
                        "desc": f"Leaked token in trace: Authorization: Bearer {raw_jwt}",
                        "cweid": "693",
                        "instances": [
                            {
                                "uri": f"https://app.example.test/api?api_key={raw_sk}",
                                "method": "GET",
                                "evidence": f"Cookie: {raw_cookie}",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    zap_file = tmp_path / "reports" / "zap_secrets.json"
    zap_file.write_text(json.dumps(zap_payload), encoding="utf-8")

    inspected = service.inspect_scan_report("reports/zap_secrets.json")
    assert inspected["status"] == "ok"
    assert inspected["detected_scanner"] == "zap"
    assert inspected["redacted_secrets_count"] >= 3

    serialized = json.dumps(inspected)
    assert raw_jwt not in serialized
    assert raw_sk not in serialized
    assert raw_cookie not in serialized
    assert "[REDACTED]" in serialized

    # Out-of-workspace rejection
    blocked = service.inspect_scan_report("../outside.json")
    assert blocked["status"] == "error"
    assert blocked["error_type"] == "WorkspaceBoundaryError"


def test_mcp_tool_preview_triage_plan_zero_network_and_cache_hits(tmp_path: Path) -> None:
    report_path = _copy_trivy_into_workspace(tmp_path, "reports/trivy.json")
    cache_dir = tmp_path / ".vex-triage-cache"

    # Pre-populate cache for one finding to verify cache-hit accounting
    _, parsed_findings = create_default_registry().parse_file(report_path, scanner="trivy")
    first_finding = parsed_findings[0]
    cache = TriageCache(cache_dir)
    cache.put(
        first_finding.fingerprint,
        "test-model-preview",
        TriageResult(
            finding_id=first_finding.id,
            vulnerability_name=first_finding.title,
            state=VexState.EXPLOITABLE,
            justification=None,
            confidence=0.9,
            detail="Cached verdict.",
            model_used="test-model-preview",
        ),
        PROMPT_VERSION,
    )

    settings = TriageSettings(
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_base_url="http://127.0.0.1:1/v1",
        llm_model="test-model-preview",
        llm_api_key=None,
    )

    def _forbid_provider(_cfg: TriageSettings) -> BaseLLMProvider:
        msg = "preview_triage_plan must never instantiate an LLM provider"
        raise AssertionError(msg)

    service = VexTriageMCPService(
        WorkspaceGuard(root=tmp_path),
        settings_loader=lambda: settings,
        provider_factory=_forbid_provider,
    )

    plan = service.preview_triage_plan(
        "reports/trivy.json",
        cache_dir=".vex-triage-cache",
        use_cache=True,
    )
    assert plan["status"] == "ok"
    assert plan["detected_scanner"] == "trivy"
    assert plan["total_findings"] == 3
    assert plan["filtered_findings"] == 3
    assert plan["unique_findings"] == 3
    assert plan["cache_hits"] == 1
    assert plan["llm_calls_needed"] == 2
    assert plan["estimated_input_tokens"] > 0

    # Reject escaping cache_dir
    blocked = service.preview_triage_plan("reports/trivy.json", cache_dir="../outside-cache")
    assert blocked["status"] == "error"
    assert blocked["error_type"] == "WorkspaceBoundaryError"


async def test_mcp_tool_triage_scan_report_writes_0o600_files_and_blocks_escape(
    tmp_path: Path,
) -> None:
    _copy_trivy_into_workspace(tmp_path, "reports/trivy.json")
    secret_api_key = "sk-mcp-super-secret-api-key-987654321"
    settings = TriageSettings(
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_base_url="http://localhost:11434/v1",
        llm_model="mock-vex-model",
        llm_api_key=SecretStr(secret_api_key),
    )

    stub_provider = _StubAsyncLLMProvider(settings)
    service = VexTriageMCPService(
        WorkspaceGuard(root=tmp_path),
        settings_loader=lambda: settings,
        provider_factory=lambda _cfg: stub_provider,
    )

    result = await service.triage_scan_report(
        "reports/trivy.json",
        min_severity="high",
        output_dir="vex-out",
        use_cache=True,
    )
    assert result["status"] == "ok"
    assert result["detected_scanner"] == "trivy"
    assert result["filtered_findings"] == 2
    assert result["unique_findings"] == 2
    assert result["cache_stats"]["llm_calls"] == 2
    assert result["summary_counts"]["exploitable"] == 1
    assert result["summary_counts"]["not_affected"] == 1
    assert stub_provider.call_count == 2

    # Ensure API key never leaks into MCP payload or generated reports
    assert secret_api_key not in json.dumps(result)

    generated = {entry["format"]: entry["path"] for entry in result["generated_files"]}
    assert set(generated.keys()) == {"cyclonedx", "markdown"}

    cdx_path = tmp_path / generated["cyclonedx"]
    md_path = tmp_path / generated["markdown"]
    assert cdx_path.is_file()
    assert md_path.is_file()

    if os.name == "posix":
        assert stat.S_IMODE(cdx_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(md_path.stat().st_mode) == 0o600

    cdx_doc = json.loads(cdx_path.read_text(encoding="utf-8"))
    assert cdx_doc["bomFormat"] == "CycloneDX"
    assert cdx_doc["specVersion"] == "1.6"
    assert len(cdx_doc["vulnerabilities"]) == 2
    assert secret_api_key not in cdx_path.read_text(encoding="utf-8")
    assert secret_api_key not in md_path.read_text(encoding="utf-8")

    # Block out-of-workspace output_dir
    escaped = await service.triage_scan_report(
        "reports/trivy.json",
        output_dir="../escaped-output",
    )
    assert escaped["status"] == "error"
    assert escaped["error_type"] == "WorkspaceBoundaryError"
    assert not (tmp_path.parent / "escaped-output").exists()


def test_mcp_tool_export_vex_assessments_validation_and_zero_llm_export(tmp_path: Path) -> None:
    _copy_trivy_into_workspace(tmp_path, "reports/trivy.json")

    def _forbid_provider(_cfg: TriageSettings) -> BaseLLMProvider:
        msg = "export_vex_assessments must never call an LLM provider"
        raise AssertionError(msg)

    service = VexTriageMCPService(
        WorkspaceGuard(root=tmp_path),
        provider_factory=_forbid_provider,
    )

    inspected = service.inspect_scan_report("reports/trivy.json")
    fp_by_id = {item["id"]: item["fingerprint"] for item in inspected["findings"]}

    # 1. Reject legacy OpenVEX justification code
    legacy_err = service.export_vex_assessments(
        "reports/trivy.json",
        assessments=[
            {
                "finding_id": "CVE-2026-10002",
                "state": "not_affected",
                "justification": "vulnerable_code_not_present",
                "confidence": 0.9,
                "detail": "Legacy OpenVEX code must be rejected.",
            }
        ],
        formats=["cyclonedx", "openvex"],
        output_dir="bad-out-1",
    )
    assert legacy_err["status"] == "error"
    assert legacy_err["error_type"] == "AssessmentValidationError"
    assert not (tmp_path / "bad-out-1").exists()

    # 2. Reject justification when state is 'exploitable'
    state_err = service.export_vex_assessments(
        "reports/trivy.json",
        assessments=[
            {
                "finding_id": "CVE-2026-10001",
                "state": "exploitable",
                "justification": "code_not_reachable",
                "confidence": 0.95,
                "detail": "Invalid justification on exploitable state.",
            }
        ],
        formats=["cyclonedx", "openvex"],
        output_dir="bad-out-2",
    )
    assert state_err["status"] == "error"
    assert state_err["error_type"] == "AssessmentValidationError"
    assert "only allowed when state is 'not_affected'" in " ".join(state_err["details"])
    assert not (tmp_path / "bad-out-2").exists()

    # 3. Valid assessments paired by finding_id and fingerprint -> CycloneDX v1.6 + OpenVEX v0.2.0
    exported = service.export_vex_assessments(
        "reports/trivy.json",
        assessments=[
            {
                "finding_id": "CVE-2026-10001",
                "state": "exploitable",
                "confidence": 0.96,
                "detail": "Verified reachable HTTP header parsing path in app/server.py.",
                "remediation": "Upgrade synthetic-http to 1.2.4.",
            },
            {
                "fingerprint": fp_by_id["CVE-2026-10002"],
                "state": "not_affected",
                "justification": "code_not_reachable",
                "confidence": 0.91,
                "detail": "YAML alias loader is never invoked by the application.",
            },
        ],
        formats=["cyclonedx", "openvex"],
        output_dir="agent-vex",
        assessor_name="code-review-agent",
    )
    assert exported["status"] == "ok"
    assert exported["assessed_count"] == 2
    assert exported["unassessed_count"] == 1
    assert exported["assessor_name"] == "code-review-agent"
    assert exported["summary_counts"]["exploitable"] == 1
    assert exported["summary_counts"]["not_affected"] == 1

    files = {entry["format"]: tmp_path / entry["path"] for entry in exported["generated_files"]}
    assert set(files.keys()) == {"cyclonedx", "openvex"}

    cdx_doc = json.loads(files["cyclonedx"].read_text(encoding="utf-8"))
    assert cdx_doc["bomFormat"] == "CycloneDX"
    assert cdx_doc["specVersion"] == "1.6"
    assert len(cdx_doc["vulnerabilities"]) == 2

    openvex_doc = json.loads(files["openvex"].read_text(encoding="utf-8"))
    assert openvex_doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(openvex_doc["statements"]) == 2
    statuses = {stmt["vulnerability"]["name"]: stmt["status"] for stmt in openvex_doc["statements"]}
    assert statuses == {"CVE-2026-10001": "affected", "CVE-2026-10002": "not_affected"}

    if os.name == "posix":
        assert stat.S_IMODE(files["cyclonedx"].stat().st_mode) == 0o600
        assert stat.S_IMODE(files["openvex"].stat().st_mode) == 0o600


async def test_create_mcp_server_registers_all_5_tools_with_zero_stdout(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _copy_trivy_into_workspace(tmp_path, "reports/trivy.json")

    server = create_mcp_server(workspace_root=tmp_path)
    tools = await server.list_tools()
    tool_names = {tool.name for tool in tools}
    assert tool_names == {
        "list_supported_scanners",
        "inspect_scan_report",
        "preview_triage_plan",
        "triage_scan_report",
        "export_vex_assessments",
    }

    call_result = await server.call_tool("list_supported_scanners", {})
    assert call_result.is_error is False
    assert call_result.structured_content is not None
    assert call_result.structured_content["status"] == "ok"

    captured = capsys.readouterr()
    assert captured.out == ""


# ---------------------------------------------------------------------------
# CLI Tests for `mcp` and `clear-cache`
# ---------------------------------------------------------------------------


def test_cli_mcp_help_and_invalid_transport() -> None:
    runner = CliRunner()

    help_res = runner.invoke(app, ["mcp", "--help"])
    assert help_res.exit_code == 0
    assert "--workspace-root" in help_res.output
    assert "--transport" in help_res.output
    assert "stdio" in help_res.output

    bad_transport = runner.invoke(app, ["mcp", "--transport", "sse"])
    assert bad_transport.exit_code == 1
    assert "Only 'stdio' is supported" in bad_transport.output


def test_cli_clear_cache_dry_run_and_removal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    runner = CliRunner()
    cache_dir = tmp_path / ".vex-triage-cache"

    # Non-existent cache directory exits cleanly
    missing_res = runner.invoke(app, ["clear-cache", "--cache-dir", str(cache_dir)])
    assert missing_res.exit_code == 0
    assert "does not exist" in missing_res.output

    # Populate cache with 2 valid entries
    cache = TriageCache(cache_dir)
    for idx in range(2):
        cache.put(
            f"fp-{idx}",
            "test-model",
            TriageResult(
                finding_id=f"CVE-2026-2000{idx}",
                vulnerability_name=f"Synthetic #{idx}",
                state=VexState.NOT_AFFECTED,
                justification=VexJustification.CODE_NOT_PRESENT,
                confidence=0.95,
                detail="Not present in build.",
                model_used="test-model",
            ),
            PROMPT_VERSION,
        )
    assert len(cache.list_entries()) == 2

    # Dry-run leaves entries intact
    dry_res = runner.invoke(app, ["clear-cache", "--cache-dir", str(cache_dir), "--dry-run"])
    assert dry_res.exit_code == 0
    assert "Found 2 cached triage entry(ies)" in dry_res.output
    assert len(cache.list_entries()) == 2

    # Actual clear removes all entries and empty directory
    clear_res = runner.invoke(app, ["clear-cache", "--cache-dir", str(cache_dir)])
    assert clear_res.exit_code == 0
    assert "Cleared 2 cached triage entry(ies)" in clear_res.output
    assert not cache_dir.exists()
