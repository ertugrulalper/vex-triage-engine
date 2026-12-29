"""Executive and developer-friendly GitHub-flavored Markdown report exporter."""

from __future__ import annotations

from collections import Counter
from typing import ClassVar, Final

from vex_triage.exporters.base import (
    BaseExporter,
    TriageReportBundle,
    iso_utc,
    sanitize_finding_for_report,
    sanitize_text_for_report,
)
from vex_triage.models import NormalizedFinding, Severity, TriageResult, VexState

_SEVERITY_ORDER: Final[tuple[Severity, ...]] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.UNKNOWN,
)

_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}


def _md_escape(value: str) -> str:
    """Escape pipe characters and collapse newlines for safe Markdown table cells."""
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def _format_location(finding: NormalizedFinding) -> str:
    parts: list[str] = []
    if finding.component:
        comp = f"{finding.component}@{finding.version}" if finding.version else finding.component
        parts.append(comp)
    if finding.location:
        parts.append(finding.location)
    return " / ".join(parts) if parts else "-"


class MarkdownExporter(BaseExporter):
    """Exports triage assessments as a structured GitHub-flavored Markdown summary report."""

    format_name: ClassVar[str] = "markdown"
    file_extension: ClassVar[str] = ".md"
    media_type: ClassVar[str] = "text/markdown"

    def render(self, bundle: TriageReportBundle) -> str:
        """Render the TriageReportBundle into GitHub-flavored Markdown."""
        sanitized_pairs: list[tuple[NormalizedFinding, TriageResult]] = [
            (sanitize_finding_for_report(finding), result) for finding, result in bundle.pairs()
        ]
        sorted_pairs = sorted(
            sanitized_pairs,
            key=lambda pair: (_SEVERITY_RANK[pair[0].severity], pair[0].id),
            reverse=True,
        )

        state_counts = bundle.state_counts()
        resolved_total = (
            state_counts[VexState.RESOLVED] + state_counts[VexState.RESOLVED_WITH_PEDIGREE]
        )

        lines: list[str] = [
            f"# VEX Triage Report: {bundle.target_name}",
            "",
            f"- **Scanner:** `{bundle.scanner}`",
            f"- **Generated At (UTC):** `{iso_utc(bundle.generated_at)}`",
            f"- **Tool:** `vex-triage-engine/{bundle.tool_version}`",
            f"- **Secrets Redacted Before Egress:** `{bundle.redacted_count}`",
            "",
            "## Executive Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Total Findings Triaged | {len(sorted_pairs)} |",
            f"| Exploitable | {state_counts[VexState.EXPLOITABLE]} |",
            f"| In Triage | {state_counts[VexState.IN_TRIAGE]} |",
            f"| Not Affected | {state_counts[VexState.NOT_AFFECTED]} |",
            f"| False Positive | {state_counts[VexState.FALSE_POSITIVE]} |",
            f"| Resolved | {resolved_total} |",
            f"| Secrets Redacted | {bundle.redacted_count} |",
            "",
            "## Severity x VEX State Matrix",
            "",
            "| Severity | Exploitable | In Triage | Not Affected | False Positive "
            "| Resolved | Total |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]

        matrix: Counter[tuple[Severity, VexState]] = Counter(
            (finding.severity, result.state) for finding, result in sorted_pairs
        )
        for severity in _SEVERITY_ORDER:
            exp = matrix[(severity, VexState.EXPLOITABLE)]
            tri = matrix[(severity, VexState.IN_TRIAGE)]
            na = matrix[(severity, VexState.NOT_AFFECTED)]
            fp = matrix[(severity, VexState.FALSE_POSITIVE)]
            res = (
                matrix[(severity, VexState.RESOLVED)]
                + matrix[(severity, VexState.RESOLVED_WITH_PEDIGREE)]
            )
            row_total = exp + tri + na + fp + res
            lines.append(
                f"| {severity.value.upper()} | {exp} | {tri} | {na} | {fp} | {res} | {row_total} |"
            )

        exploitable = [p for p in sorted_pairs if p[1].state == VexState.EXPLOITABLE]
        not_affected_or_fp = [
            p
            for p in sorted_pairs
            if p[1].state in {VexState.NOT_AFFECTED, VexState.FALSE_POSITIVE}
        ]
        resolved = [
            p
            for p in sorted_pairs
            if p[1].state in {VexState.RESOLVED, VexState.RESOLVED_WITH_PEDIGREE}
        ]
        in_triage = [p for p in sorted_pairs if p[1].state == VexState.IN_TRIAGE]

        lines.extend(["", "## Actionable / Exploitable Findings", ""])
        if not exploitable:
            lines.append("_No exploitable findings identified._")
        else:
            for finding, result in exploitable:
                cwe_label = finding.cwe or "N/A"
                loc_label = _format_location(finding)
                detail = sanitize_text_for_report(result.detail)
                remediation = (
                    sanitize_text_for_report(result.remediation)
                    if result.remediation
                    else "Review finding and apply vendor patch or mitigating control."
                )
                lines.extend(
                    [
                        f"### [{finding.severity.value.upper()}] {finding.id} — {finding.title}",
                        "",
                        f"- **Location / Target:** `{loc_label}`",
                        f"- **CWE:** `{cwe_label}`",
                        f"- **Confidence:** `{result.confidence:.0%}`",
                        f"- **Model:** `{result.model_used}`",
                        f"- **Analysis:** {detail}",
                        f"- **Remediation:** {remediation}",
                        "",
                    ]
                )

        lines.extend(["", "## Not Affected / False Positive Findings", ""])
        if not not_affected_or_fp:
            lines.append("_No findings classified as not affected or false positive._")
        else:
            lines.extend(
                [
                    "| Severity | ID | State | Justification | Confidence | Analysis |",
                    "| --- | --- | --- | --- | ---: | --- |",
                ]
            )
            for finding, result in not_affected_or_fp:
                just_val = result.justification.value if result.justification is not None else "-"
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{_md_escape(finding.id)}` | "
                    f"`{result.state.value}` | `{just_val}` | {result.confidence:.0%} | {detail} |"
                )

        if resolved:
            lines.extend(["", "## Resolved Findings", ""])
            lines.extend(
                [
                    "| Severity | ID | State | Confidence | Analysis |",
                    "| --- | --- | --- | ---: | --- |",
                ]
            )
            for finding, result in resolved:
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{_md_escape(finding.id)}` | "
                    f"`{result.state.value}` | {result.confidence:.0%} | {detail} |"
                )

        lines.extend(["", "## In-Triage / Errors", ""])
        if not in_triage:
            lines.append("_No findings remaining in triage or encountering errors._")
        else:
            lines.extend(
                [
                    "| Severity | ID | Location | Confidence | Detail |",
                    "| --- | --- | --- | ---: | --- |",
                ]
            )
            for finding, result in in_triage:
                loc_label = _md_escape(_format_location(finding))
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{_md_escape(finding.id)}` | "
                    f"`{loc_label}` | {result.confidence:.0%} | {detail} |"
                )

        return "\n".join(lines).rstrip() + "\n"
