"""Official OpenVEX v0.2.0 JSON exporter with CycloneDX-to-OpenVEX state/justification mapping."""

from __future__ import annotations

import json
import uuid
from typing import Any, ClassVar, Final

from vex_triage.exporters.base import (
    BaseExporter,
    TriageReportBundle,
    iso_utc,
    sanitize_finding_for_report,
    sanitize_text_for_report,
)
from vex_triage.models import NormalizedFinding, VexJustification, VexState

OPENVEX_CONTEXT: Final[str] = "https://openvex.dev/ns/v0.2.0"

CYCLONEDX_TO_OPENVEX_STATUS: Final[dict[VexState, str]] = {
    VexState.EXPLOITABLE: "affected",
    VexState.NOT_AFFECTED: "not_affected",
    VexState.FALSE_POSITIVE: "not_affected",
    VexState.RESOLVED: "fixed",
    VexState.RESOLVED_WITH_PEDIGREE: "fixed",
    VexState.IN_TRIAGE: "under_investigation",
}

CYCLONEDX_TO_OPENVEX_JUSTIFICATION: Final[dict[VexJustification, str]] = {
    VexJustification.CODE_NOT_PRESENT: "vulnerable_code_not_present",
    VexJustification.CODE_NOT_REACHABLE: "vulnerable_code_not_in_execute_path",
    VexJustification.REQUIRES_DEPENDENCY: "component_not_present",
    VexJustification.REQUIRES_CONFIGURATION: "vulnerable_code_cannot_be_controlled_by_adversary",
    VexJustification.REQUIRES_ENVIRONMENT: "vulnerable_code_cannot_be_controlled_by_adversary",
    VexJustification.PROTECTED_BY_COMPILER: "inline_mitigations_already_exist",
    VexJustification.PROTECTED_AT_RUNTIME: "inline_mitigations_already_exist",
    VexJustification.PROTECTED_AT_PERIMETER: "inline_mitigations_already_exist",
    VexJustification.PROTECTED_BY_MITIGATING_CONTROL: "inline_mitigations_already_exist",
}


def _product_id_for_finding(finding: NormalizedFinding, target_name: str) -> str:
    """Derive an OpenVEX product @id (preferring pURL when available)."""
    if finding.purl:
        return finding.purl
    if finding.component and finding.version:
        return f"pkg:generic/{finding.component}@{finding.version}"
    if finding.component:
        return f"pkg:generic/{finding.component}"
    return target_name


class OpenVEXExporter(BaseExporter):
    """Exports triage assessments as an official OpenVEX v0.2.0 JSON document."""

    format_name: ClassVar[str] = "openvex"
    file_extension: ClassVar[str] = ".openvex.json"
    media_type: ClassVar[str] = "application/vnd.openvex+json"

    def build_document(self, bundle: TriageReportBundle) -> dict[str, Any]:
        """Construct the OpenVEX v0.2.0 JSON dictionary."""
        statements: list[dict[str, Any]] = []
        safe_target_name = sanitize_text_for_report(bundle.target_name)

        for raw_finding, result in bundle.pairs():
            finding = sanitize_finding_for_report(raw_finding)
            status = CYCLONEDX_TO_OPENVEX_STATUS[result.state]
            analyzed_ts = iso_utc(result.analyzed_at)
            safe_detail = sanitize_text_for_report(result.detail)

            statement: dict[str, Any] = {
                "vulnerability": {
                    "name": finding.id,
                    "description": finding.description or finding.title,
                },
                "products": [
                    {
                        "@id": _product_id_for_finding(finding, safe_target_name),
                    }
                ],
                "timestamp": analyzed_ts,
                "status": status,
                "status_notes": safe_detail,
            }

            if status == "not_affected":
                if result.justification is not None:
                    statement["justification"] = CYCLONEDX_TO_OPENVEX_JUSTIFICATION[
                        result.justification
                    ]
                statement["impact_statement"] = safe_detail
            elif status == "affected":
                action_text = (
                    sanitize_text_for_report(result.remediation)
                    if result.remediation
                    else safe_detail
                )
                statement["action_statement"] = action_text
                statement["action_statement_timestamp"] = analyzed_ts

            statements.append(statement)

        return {
            "@context": OPENVEX_CONTEXT,
            "@id": f"https://vex-triage-engine.local/openvex/{uuid.uuid4()}",
            "author": "vex-triage-engine",
            "timestamp": iso_utc(bundle.generated_at),
            "version": 1,
            "tooling": f"vex-triage-engine/{bundle.tool_version}",
            "statements": statements,
        }

    def render(self, bundle: TriageReportBundle) -> str:
        """Render the OpenVEX v0.2.0 document as formatted JSON."""
        return json.dumps(self.build_document(bundle), indent=2, ensure_ascii=False) + "\n"
