"""Invicti (Netsparker) JSON DAST report parser (dict and strict list formats)."""

from __future__ import annotations

from typing import ClassVar, Final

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

_STRONG_INVICTI_KEYS: Final[frozenset[str]] = frozenset(
    {
        "LookupId",
        "Certainty",
        "HttpRequest",
        "HttpResponse",
        "ProofOfConcept",
        "ExtraInformation",
    }
)
_SECONDARY_INVICTI_KEYS: Final[frozenset[str]] = frozenset(
    {
        "VulnerabilityType",
        "Classification",
    }
)
_NUCLEI_KEYS: Final[frozenset[str]] = frozenset({"template-id", "templateID"})


def _is_invicti_entry(item: object) -> bool:
    """Strictly validate that an object contains Invicti-specific vulnerability markers."""
    entry = as_dict(item)
    if entry is None:
        return False

    if any(key in entry for key in _NUCLEI_KEYS):
        return False

    if any(key in entry for key in _STRONG_INVICTI_KEYS):
        return True

    has_secondary = any(key in entry for key in _SECONDARY_INVICTI_KEYS)
    has_name_and_severity = (
        clean_str(entry.get("Name")) is not None or clean_str(entry.get("Title")) is not None
    ) and clean_str(entry.get("Severity")) is not None
    return has_secondary and has_name_and_severity


class InvictiParser(BaseParser):
    """Parser for Invicti (Netsparker) JSON reports in both dict and list export formats."""

    name: ClassVar[str] = "invicti"
    display_name: ClassVar[str] = "Invicti"
    description: ClassVar[str] = "Invicti (Netsparker) DAST JSON reports (dict and list exports)"
    supported_extensions: ClassVar[tuple[str, ...]] = (".json",)

    def can_parse(self, data: object) -> bool:
        """Detect Invicti dict payloads or strictly validated Invicti list exports."""
        root = as_dict(data)
        if root is not None:
            vulns = root.get("Vulnerabilities")
            if not isinstance(vulns, list):
                return False
            if not vulns:
                # Reject payloads that clearly belong to other top-level scanner schemas.
                return not any(key in root for key in ("runs", "Results", "site", "matches"))
            return all(isinstance(item, dict) for item in vulns) and any(
                _is_invicti_entry(item)
                or (
                    isinstance(item, dict)
                    and clean_str(item.get("Name")) is not None
                    and clean_str(item.get("Severity")) is not None
                )
                for item in vulns
            )

        if isinstance(data, list):
            if not data:
                return False
            return all(isinstance(item, dict) for item in data) and all(
                _is_invicti_entry(item) for item in data
            )

        return False

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse Invicti vulnerabilities from either a dict envelope or validated list."""
        target_url: str | None = None
        root = as_dict(data)
        if root is not None:
            raw_vulns = as_list(root.get("Vulnerabilities"))
            target = as_dict(root.get("Target")) or {}
            target_url = clean_str(target.get("Url")) or clean_str(root.get("WebsiteUrl"))
        elif isinstance(data, list):
            raw_vulns = data
        else:
            return []

        findings: list[NormalizedFinding] = []
        for vuln_obj in raw_vulns:
            vuln = as_dict(vuln_obj)
            if vuln is None:
                continue

            name = clean_str(vuln.get("Name")) or clean_str(vuln.get("Title"))
            finding_id = (
                clean_str(vuln.get("LookupId"))
                or clean_str(vuln.get("Type"))
                or name
                or "INVICTI-UNKNOWN"
            )
            title = name or finding_id
            severity = Severity.from_raw(clean_str(vuln.get("Severity")))
            description = clean_str(vuln.get("Description")) or clean_str(vuln.get("Summary"))
            location = clean_str(vuln.get("Url")) or target_url

            classification = as_dict(vuln.get("Classification")) or {}
            cwe = extract_first_cwe(classification.get("Cwe")) or extract_first_cwe(vuln.get("Cwe"))

            evidence = compact_evidence(
                {
                    "certainty": vuln.get("Certainty"),
                    "state": clean_str(vuln.get("State")),
                    "vulnerability_type": (
                        clean_str(vuln.get("VulnerabilityType")) or clean_str(vuln.get("Type"))
                    ),
                    "classification": classification or None,
                    "http_request": vuln.get("HttpRequest"),
                    "http_response": vuln.get("HttpResponse"),
                    "proof_of_concept": clean_str(vuln.get("ProofOfConcept")),
                    "remedial_actions": clean_str(vuln.get("RemedialActions")),
                }
            )

            findings.append(
                NormalizedFinding(
                    id=finding_id,
                    title=title,
                    scanner=self.name,
                    severity=severity,
                    description=description,
                    cwe=cwe,
                    location=location,
                    evidence=evidence,
                    raw_data=normalize_raw_data(vuln),
                )
            )

        return findings
