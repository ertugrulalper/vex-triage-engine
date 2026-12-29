"""Anchore Grype JSON SCA vulnerability report parser."""

from __future__ import annotations

from typing import Any, ClassVar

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


def _summarize_related_vulns(raw_related: list[Any]) -> list[dict[str, Any]]:
    """Build a concise summary of Grype relatedVulnerabilities entries."""
    summaries: list[dict[str, Any]] = []
    for rel_obj in raw_related[:10]:
        rel = as_dict(rel_obj)
        if rel is None:
            continue
        item = compact_evidence(
            {
                "id": clean_str(rel.get("id")),
                "severity": clean_str(rel.get("severity")),
                "data_source": clean_str(rel.get("dataSource")),
            }
        )
        if item is not None:
            summaries.append(item)
    return summaries


class GrypeParser(BaseParser):
    """Parser for Anchore Grype JSON vulnerability reports."""

    name: ClassVar[str] = "grype"
    display_name: ClassVar[str] = "Anchore Grype"
    description: ClassVar[str] = "Anchore Grype SCA container and SBOM vulnerability JSON reports"
    supported_extensions: ClassVar[tuple[str, ...]] = (".json",)

    def can_parse(self, data: object) -> bool:
        """Detect Grype JSON payloads by matches list and descriptor or match structure."""
        root = as_dict(data)
        if root is None:
            return False

        matches = root.get("matches")
        if not isinstance(matches, list):
            return False

        descriptor = as_dict(root.get("descriptor"))
        if descriptor is not None:
            desc_name = clean_str(descriptor.get("name"))
            if desc_name is not None and desc_name.lower() == "grype":
                return True

        return any(
            isinstance(match, dict)
            and isinstance(match.get("vulnerability"), dict)
            and isinstance(match.get("artifact"), dict)
            for match in matches
        )

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse Anchore Grype matches into NormalizedFinding objects."""
        root = as_dict(data)
        if root is None:
            return []

        findings: list[NormalizedFinding] = []
        for match_obj in as_list(root.get("matches")):
            match = as_dict(match_obj)
            if match is None:
                continue

            vuln = as_dict(match.get("vulnerability")) or {}
            artifact = as_dict(match.get("artifact")) or {}

            vuln_id = clean_str(vuln.get("id")) or "GRYPE-UNKNOWN"
            component = clean_str(artifact.get("name"))
            version = clean_str(artifact.get("version"))
            purl = clean_str(artifact.get("purl"))

            title = clean_str(vuln.get("title")) or (
                f"{vuln_id} in {component}" if component else vuln_id
            )
            severity = Severity.from_raw(clean_str(vuln.get("severity")))

            related_raw = as_list(match.get("relatedVulnerabilities"))
            description = clean_str(vuln.get("description"))
            if description is None:
                for rel_obj in related_raw:
                    rel = as_dict(rel_obj)
                    if rel is not None and (rel_desc := clean_str(rel.get("description"))):
                        description = rel_desc
                        break

            cwe = extract_first_cwe(vuln.get("cwe"))
            if cwe is None:
                for rel_obj in related_raw:
                    rel = as_dict(rel_obj)
                    if rel is not None and (rel_cwe := extract_first_cwe(rel.get("cwe"))):
                        cwe = rel_cwe
                        break

            location: str | None = None
            for loc_obj in as_list(artifact.get("locations")):
                loc = as_dict(loc_obj)
                if loc is not None and (path := clean_str(loc.get("path"))):
                    location = path
                    break

            fix = as_dict(vuln.get("fix")) or {}
            fix_versions = [
                cleaned
                for item in as_list(fix.get("versions"))
                if (cleaned := clean_str(item)) is not None
            ]
            urls = [
                cleaned
                for item in as_list(vuln.get("urls"))[:10]
                if (cleaned := clean_str(item)) is not None
            ]
            related_summary = _summarize_related_vulns(related_raw)

            evidence = compact_evidence(
                {
                    "fix_versions": fix_versions or None,
                    "fix_state": clean_str(fix.get("state")),
                    "data_source": clean_str(vuln.get("dataSource")),
                    "namespace": clean_str(vuln.get("namespace")),
                    "artifact_type": clean_str(artifact.get("type")),
                    "artifact_language": clean_str(artifact.get("language")),
                    "related_vulnerabilities": related_summary or None,
                    "urls": urls or None,
                }
            )

            findings.append(
                NormalizedFinding(
                    id=vuln_id,
                    title=title,
                    scanner=self.name,
                    severity=severity,
                    description=description,
                    component=component,
                    version=version,
                    purl=purl,
                    cwe=cwe,
                    location=location,
                    evidence=evidence,
                    raw_data=normalize_raw_data(match),
                )
            )

        return findings
