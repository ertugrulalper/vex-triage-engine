"""Official OWASP CycloneDX v1.6 VEX JSON exporter."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, ClassVar, Final

from vex_triage.exporters.base import (
    BaseExporter,
    TriageReportBundle,
    iso_utc,
    sanitize_finding_for_report,
    sanitize_text_for_report,
)
from vex_triage.models import NormalizedFinding, VexState

_CWE_NUMBER_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bCWE-(\d+)\b")
_TARGET_BOM_REF: Final[str] = "target-application"


def _extract_cwe_integers(cwe: str | None) -> list[int]:
    """Extract unique positive integer CWE IDs from a normalized CWE string."""
    if not cwe:
        return []
    matches = _CWE_NUMBER_RE.findall(cwe)
    seen: set[int] = set()
    result: list[int] = []
    for raw_num in matches:
        num = int(raw_num)
        if num > 0 and num not in seen:
            seen.add(num)
            result.append(num)
    if not result and cwe.strip().isdigit():
        num = int(cwe.strip())
        if num > 0:
            result.append(num)
    return result


def _component_dedup_key(finding: NormalizedFinding) -> str | None:
    """Return a stable deduplication key for a finding's component, or None if unassociated."""
    if finding.purl:
        return f"purl:{finding.purl}"
    if finding.component:
        version_part = finding.version or ""
        return f"comp:{finding.component}@{version_part}"
    return None


def _build_component_entry(finding: NormalizedFinding) -> tuple[str, dict[str, Any]]:
    """Build a CycloneDX v1.6 component object and its bom-ref."""
    if finding.purl:
        bom_ref = finding.purl
        name = finding.component or finding.purl.rsplit("/", maxsplit=1)[-1].split("@")[0]
    else:
        if finding.component is None:
            msg = "Cannot build a CycloneDX component entry without a purl or component name."
            raise ValueError(msg)
        bom_ref = (
            f"component:{finding.component}@{finding.version}"
            if finding.version
            else f"component:{finding.component}"
        )
        name = finding.component

    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": name,
    }
    if finding.version:
        component["version"] = finding.version
    if finding.purl:
        component["purl"] = finding.purl

    return bom_ref, component


class CycloneDXExporter(BaseExporter):
    """Exports triage assessments as an official OWASP CycloneDX v1.6 VEX JSON document."""

    format_name: ClassVar[str] = "cyclonedx"
    file_extension: ClassVar[str] = ".cdx.json"
    media_type: ClassVar[str] = "application/vnd.cyclonedx+json"

    def build_document(self, bundle: TriageReportBundle) -> dict[str, Any]:
        """Construct the CycloneDX v1.6 VEX JSON dictionary."""
        components_by_key: dict[str, dict[str, Any]] = {}
        bom_ref_by_key: dict[str, str] = {}
        vulnerabilities: list[dict[str, Any]] = []

        for raw_finding, result in bundle.pairs():
            finding = sanitize_finding_for_report(raw_finding)
            comp_key = _component_dedup_key(finding)
            if comp_key is not None:
                if comp_key not in components_by_key:
                    bom_ref, comp_obj = _build_component_entry(finding)
                    components_by_key[comp_key] = comp_obj
                    bom_ref_by_key[comp_key] = bom_ref
                affected_ref = bom_ref_by_key[comp_key]
            else:
                affected_ref = _TARGET_BOM_REF

            analyzed_ts = iso_utc(result.analyzed_at)
            analysis: dict[str, Any] = {
                "state": result.state.value,
                "detail": sanitize_text_for_report(result.detail),
                "firstIssued": analyzed_ts,
                "lastUpdated": analyzed_ts,
            }
            if result.state == VexState.NOT_AFFECTED and result.justification is not None:
                analysis["justification"] = result.justification.value

            vuln_entry: dict[str, Any] = {
                "id": finding.id,
                "source": {"name": finding.scanner},
                "ratings": [
                    {
                        "severity": finding.severity.value,
                        "method": "other",
                    }
                ],
                "description": finding.description or finding.title,
                "analysis": analysis,
                "affects": [{"ref": affected_ref}],
            }

            cwes = _extract_cwe_integers(finding.cwe)
            if cwes:
                vuln_entry["cwes"] = cwes

            if result.remediation:
                vuln_entry["recommendation"] = sanitize_text_for_report(result.remediation)

            properties: list[dict[str, str]] = [
                {"name": "vex-triage:confidence", "value": f"{result.confidence:.2f}"},
                {"name": "vex-triage:model", "value": sanitize_text_for_report(result.model_used)},
            ]
            if finding.location:
                properties.append({"name": "vex-triage:location", "value": finding.location})
            vuln_entry["properties"] = properties

            vulnerabilities.append(vuln_entry)

        document: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": iso_utc(bundle.generated_at),
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "vex-triage-engine",
                            "version": bundle.tool_version,
                        }
                    ]
                },
                "component": {
                    "type": "application",
                    "bom-ref": _TARGET_BOM_REF,
                    "name": sanitize_text_for_report(bundle.target_name),
                },
            },
            "components": list(components_by_key.values()),
            "vulnerabilities": vulnerabilities,
        }
        return document

    def render(self, bundle: TriageReportBundle) -> str:
        """Render the CycloneDX v1.6 VEX document as formatted JSON."""
        return json.dumps(self.build_document(bundle), indent=2, ensure_ascii=False) + "\n"
