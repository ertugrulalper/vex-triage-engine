"""Executive and developer-friendly GitHub-flavored Markdown report exporter."""

from __future__ import annotations

import re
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

_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]+")
_UNSAFE_URI_SCHEME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(javascript|vbscript)[ \t]*:|(data)[ \t]*:(?=[A-Za-z0-9;,+/=-])"
)
_RAW_URL_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>()\[\]`\"']++")


def _defang_unsafe_schemes(text: str) -> str:
    def _replace_scheme(match: re.Match[str]) -> str:
        scheme = match.group(1) or match.group(2)
        return f"{scheme}&#58;"

    return _UNSAFE_URI_SCHEME_RE.sub(_replace_scheme, text)


def _md_escape(value: str) -> str:
    """Sanitize untrusted prose for Markdown headings, lists, and table cells.

    Collapses newlines/control chars, escapes table pipes, HTML tags, brackets, and backticks,
    neutralizes ``javascript:`` / ``data:`` / ``vbscript:`` schemes, and wraps raw HTTP(S)/FTP
    URLs in inline code spans so they are never rendered as clickable Markdown links.
    """
    collapsed = _CONTROL_CHARS_RE.sub(" ", value)
    defanged = _defang_unsafe_schemes(collapsed)

    parts: list[str] = []
    cursor = 0
    for url_match in _RAW_URL_RE.finditer(defanged):
        prefix = defanged[cursor : url_match.start()]
        parts.append(_escape_md_text_fragment(prefix))
        safe_url = url_match.group(0).replace("\\", "\\\\").replace("|", "\\|")
        parts.append(f"`{safe_url}`")
        cursor = url_match.end()
    parts.append(_escape_md_text_fragment(defanged[cursor:]))
    return "".join(parts)


def _escape_md_text_fragment(fragment: str) -> str:
    return (
        fragment.replace("&", "&amp;")
        # Preserve intentional &#58; entity emitted by _defang_unsafe_schemes
        .replace("&amp;#58;", "&#58;")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


def _md_code(value: str, *, in_table: bool = False) -> str:
    """Sanitize untrusted values placed inside single-backtick Markdown code spans."""
    collapsed = _CONTROL_CHARS_RE.sub(" ", value)
    cleaned = (
        _defang_unsafe_schemes(collapsed)
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    if in_table:
        cleaned = cleaned.replace("\\", "\\\\").replace("|", "\\|")
    return cleaned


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

        safe_target = _md_escape(sanitize_text_for_report(bundle.target_name))
        safe_scanner = _md_code(sanitize_text_for_report(bundle.scanner))
        safe_version = _md_code(sanitize_text_for_report(bundle.tool_version))

        lines: list[str] = [
            f"# VEX Triage Report: {safe_target}",
            "",
            f"- **Scanner:** `{safe_scanner}`",
            f"- **Generated At (UTC):** `{iso_utc(bundle.generated_at)}`",
            f"- **Tool:** `vex-triage-engine/{safe_version}`",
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
                cwe_label = _md_code(finding.cwe or "N/A")
                loc_label = _md_code(_format_location(finding))
                safe_id = _md_escape(finding.id)
                safe_title = _md_escape(finding.title)
                safe_model = _md_code(sanitize_text_for_report(result.model_used))
                detail = _md_escape(sanitize_text_for_report(result.detail))
                remediation = (
                    _md_escape(sanitize_text_for_report(result.remediation))
                    if result.remediation
                    else "Review finding and apply vendor patch or mitigating control."
                )
                lines.extend(
                    [
                        f"### [{finding.severity.value.upper()}] {safe_id} — {safe_title}",
                        "",
                        f"- **Location / Target:** `{loc_label}`",
                        f"- **CWE:** `{cwe_label}`",
                        f"- **Confidence:** `{result.confidence:.0%}`",
                        f"- **Model:** `{safe_model}`",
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
                safe_id = _md_code(finding.id, in_table=True)
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{safe_id}` | "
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
                safe_id = _md_code(finding.id, in_table=True)
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{safe_id}` | "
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
                safe_id = _md_code(finding.id, in_table=True)
                loc_label = _md_code(_format_location(finding), in_table=True)
                detail = _md_escape(sanitize_text_for_report(result.detail))
                lines.append(
                    f"| {finding.severity.value.upper()} | `{safe_id}` | "
                    f"`{loc_label}` | {result.confidence:.0%} | {detail} |"
                )

        return "\n".join(lines).rstrip() + "\n"
