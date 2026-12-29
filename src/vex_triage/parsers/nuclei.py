"""ProjectDiscovery Nuclei JSON and JSONL report parser."""

from __future__ import annotations

from typing import ClassVar

from vex_triage.models import NormalizedFinding, Severity
from vex_triage.parsers.base import (
    BaseParser,
    as_dict,
    as_list,
    clean_str,
    compact_evidence,
    extract_first_cwe,
    normalize_raw_data,
)


def _is_nuclei_entry(item: object) -> bool:
    """Return True if an object has Nuclei template-id/templateID and info dictionary."""
    entry = as_dict(item)
    if entry is None:
        return False
    has_template_id = (
        clean_str(entry.get("template-id")) is not None
        or clean_str(entry.get("templateID")) is not None
    )
    return has_template_id and isinstance(entry.get("info"), dict)


def _extract_primary_cve(raw_cve: object) -> str | None:
    """Extract the first non-empty CVE identifier from a scalar or list classification field."""
    if isinstance(raw_cve, list):
        for item in raw_cve:
            cleaned = clean_str(item)
            if cleaned is not None:
                return cleaned.upper()
        return None
    cleaned = clean_str(raw_cve)
    return cleaned.upper() if cleaned is not None else None


class NucleiParser(BaseParser):
    """Parser for ProjectDiscovery Nuclei JSON and JSONL findings."""

    name: ClassVar[str] = "nuclei"
    display_name: ClassVar[str] = "Nuclei"
    description: ClassVar[str] = "ProjectDiscovery Nuclei JSON and JSONL scan exports"
    supported_extensions: ClassVar[tuple[str, ...]] = (".jsonl", ".json")

    def can_parse(self, data: object) -> bool:
        """Detect Nuclei single-object or list/JSONL payloads."""
        if isinstance(data, dict):
            return _is_nuclei_entry(data)
        if isinstance(data, list) and data:
            return all(_is_nuclei_entry(item) for item in data)
        return False

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse Nuclei findings from a list (JSON/JSONL) or single object."""
        if isinstance(data, dict):
            entries: list[object] = [data]
        elif isinstance(data, list):
            entries = data
        else:
            return []

        findings: list[NormalizedFinding] = []
        for entry_obj in entries:
            entry = as_dict(entry_obj)
            if entry is None or not _is_nuclei_entry(entry):
                continue

            template_id = (
                clean_str(entry.get("template-id"))
                or clean_str(entry.get("templateID"))
                or "NUCLEI-UNKNOWN"
            )
            info = as_dict(entry.get("info")) or {}
            classification = as_dict(info.get("classification")) or {}

            cve_id = _extract_primary_cve(classification.get("cve-id"))
            finding_id = cve_id or template_id
            title = clean_str(info.get("name")) or template_id
            severity = Severity.from_raw(clean_str(info.get("severity")))
            description = clean_str(info.get("description"))
            cwe = extract_first_cwe(classification.get("cwe-id"))

            host = clean_str(entry.get("host"))
            location = (
                clean_str(entry.get("matched-at"))
                or clean_str(entry.get("matchedAt"))
                or host
                or clean_str(entry.get("url"))
            )

            extracted_results = as_list(entry.get("extracted-results")) or as_list(
                entry.get("extractedResults")
            )

            evidence = compact_evidence(
                {
                    "template_id": template_id,
                    "matcher_name": (
                        clean_str(entry.get("matcher-name")) or clean_str(entry.get("matcherName"))
                    ),
                    "extracted_results": extracted_results or None,
                    "curl_command": (
                        clean_str(entry.get("curl-command")) or clean_str(entry.get("curlCommand"))
                    ),
                    "request": clean_str(entry.get("request")),
                    "response": clean_str(entry.get("response")),
                    "type": clean_str(entry.get("type")),
                    "cvss_score": classification.get("cvss-score"),
                    "tags": info.get("tags"),
                    "reference": info.get("reference"),
                }
            )

            findings.append(
                NormalizedFinding(
                    id=finding_id,
                    title=title,
                    scanner=self.name,
                    severity=severity,
                    description=description,
                    component=host,
                    cwe=cwe,
                    location=location,
                    evidence=evidence,
                    raw_data=normalize_raw_data(entry),
                )
            )

        return findings
