"""Structured native JSON report exporter."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from vex_triage.exporters.base import (
    BaseExporter,
    TriageReportBundle,
    iso_utc,
    sanitize_finding_for_report,
    sanitize_text_for_report,
)


class JsonReportExporter(BaseExporter):
    """Exports paired normalized findings, triage decisions, and executive telemetry as JSON."""

    format_name: ClassVar[str] = "json"
    file_extension: ClassVar[str] = ".json"
    media_type: ClassVar[str] = "application/json"

    def build_document(self, bundle: TriageReportBundle) -> dict[str, Any]:
        """Build the structured native JSON report dictionary with all secrets redacted."""
        state_counts = {state.value: count for state, count in bundle.state_counts().items()}
        severity_counts = {sev.value: count for sev, count in bundle.severity_counts().items()}

        items: list[dict[str, Any]] = []
        for raw_finding, result in bundle.pairs():
            clean_finding = sanitize_finding_for_report(raw_finding)
            triage_dump = result.model_dump(mode="json")
            triage_dump["finding_id"] = clean_finding.id
            triage_dump["vulnerability_name"] = sanitize_text_for_report(result.vulnerability_name)
            triage_dump["detail"] = sanitize_text_for_report(result.detail)
            triage_dump["model_used"] = sanitize_text_for_report(result.model_used)
            if result.remediation is not None:
                triage_dump["remediation"] = sanitize_text_for_report(result.remediation)

            items.append(
                {
                    "finding": clean_finding.model_dump(mode="json"),
                    "triage": triage_dump,
                }
            )

        return {
            "schema_version": "1.0",
            "metadata": {
                "target_name": sanitize_text_for_report(bundle.target_name),
                "scanner": sanitize_text_for_report(bundle.scanner),
                "generated_at": iso_utc(bundle.generated_at),
                "tool": "vex-triage-engine",
                "tool_version": bundle.tool_version,
            },
            "summary": {
                "total_findings": len(bundle.results),
                "by_state": state_counts,
                "by_severity": severity_counts,
                "redacted_count": bundle.redacted_count,
            },
            "items": items,
        }

    def render(self, bundle: TriageReportBundle) -> str:
        """Render the native JSON triage report."""
        return json.dumps(self.build_document(bundle), indent=2, ensure_ascii=False) + "\n"
