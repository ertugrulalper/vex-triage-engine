"""Aqua Trivy JSON report parser (vulnerabilities and misconfigurations)."""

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


class TrivyParser(BaseParser):
    """Parser for Aqua Trivy JSON scan reports."""

    name: ClassVar[str] = "trivy"
    display_name: ClassVar[str] = "Trivy"
    description: ClassVar[str] = (
        "Aqua Trivy JSON reports for OS/library CVEs and IaC misconfigurations"
    )
    supported_extensions: ClassVar[tuple[str, ...]] = (".json",)

    def can_parse(self, data: object) -> bool:
        """Detect Trivy JSON payloads by integer SchemaVersion and Results list."""
        root = as_dict(data)
        if root is None:
            return False
        schema_version = root.get("SchemaVersion")
        return (
            isinstance(root.get("Results"), list)
            and isinstance(schema_version, int)
            and not isinstance(schema_version, bool)
        )

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse Trivy Vulnerabilities (handling null lists) and optional Misconfigurations."""
        root = as_dict(data)
        if root is None:
            return []

        findings: list[NormalizedFinding] = []
        for result_obj in as_list(root.get("Results")):
            result = as_dict(result_obj)
            if result is None:
                continue

            target = clean_str(result.get("Target"))
            result_type = clean_str(result.get("Type"))
            result_class = clean_str(result.get("Class"))

            # Safely handle Trivy targets whose "Vulnerabilities" key is null or omitted.
            for vuln_obj in as_list(result.get("Vulnerabilities")):
                vuln = as_dict(vuln_obj)
                if vuln is None:
                    continue

                vuln_id = clean_str(vuln.get("VulnerabilityID")) or "TRIVY-UNKNOWN"
                pkg_name = clean_str(vuln.get("PkgName"))
                title = clean_str(vuln.get("Title")) or pkg_name or vuln_id
                severity = Severity.from_raw(clean_str(vuln.get("Severity")))
                description = clean_str(vuln.get("Description"))
                installed_version = clean_str(vuln.get("InstalledVersion"))

                pkg_identifier = as_dict(vuln.get("PkgIdentifier")) or {}
                purl = clean_str(pkg_identifier.get("PURL")) or clean_str(vuln.get("PURL"))
                cwe = extract_first_cwe(vuln.get("CweIDs"))

                refs = [
                    cleaned
                    for item in as_list(vuln.get("References"))[:10]
                    if (cleaned := clean_str(item)) is not None
                ]

                evidence = compact_evidence(
                    {
                        "fixed_version": clean_str(vuln.get("FixedVersion")),
                        "primary_url": clean_str(vuln.get("PrimaryURL")),
                        "status": clean_str(vuln.get("Status")),
                        "data_source": as_dict(vuln.get("DataSource")),
                        "target_type": result_type,
                        "target_class": result_class,
                        "pkg_path": clean_str(vuln.get("PkgPath")),
                        "references": refs or None,
                    }
                )

                findings.append(
                    NormalizedFinding(
                        id=vuln_id,
                        title=title,
                        scanner=self.name,
                        severity=severity,
                        description=description,
                        component=pkg_name,
                        version=installed_version,
                        purl=purl,
                        cwe=cwe,
                        location=target,
                        evidence=evidence,
                        raw_data=normalize_raw_data(vuln),
                    )
                )

            # Parse optional Trivy IaC/config Misconfigurations when present.
            for misconf_obj in as_list(result.get("Misconfigurations")):
                misconf = as_dict(misconf_obj)
                if misconf is None:
                    continue

                status = clean_str(misconf.get("Status"))
                if status is not None and status.upper() == "PASS":
                    continue

                misc_id = (
                    clean_str(misconf.get("ID"))
                    or clean_str(misconf.get("AVDID"))
                    or "TRIVY-MISCONF"
                )
                title = clean_str(misconf.get("Title")) or misc_id
                severity = Severity.from_raw(clean_str(misconf.get("Severity")))
                description = clean_str(misconf.get("Description")) or clean_str(
                    misconf.get("Message")
                )

                cause = as_dict(misconf.get("CauseMetadata")) or {}
                start_line = cause.get("StartLine")
                if (
                    target is not None
                    and isinstance(start_line, int)
                    and not isinstance(start_line, bool)
                    and start_line > 0
                ):
                    location: str | None = f"{target}:{start_line}"
                else:
                    location = target

                evidence = compact_evidence(
                    {
                        "type": clean_str(misconf.get("Type")),
                        "message": clean_str(misconf.get("Message")),
                        "resolution": clean_str(misconf.get("Resolution")),
                        "primary_url": clean_str(misconf.get("PrimaryURL")),
                        "status": status,
                        "provider": clean_str(cause.get("Provider")),
                        "service": clean_str(cause.get("Service")),
                        "resource": clean_str(cause.get("Resource")),
                        "target_type": result_type,
                    }
                )

                findings.append(
                    NormalizedFinding(
                        id=misc_id,
                        title=title,
                        scanner=self.name,
                        severity=severity,
                        description=description,
                        component=clean_str(cause.get("Resource")),
                        location=location,
                        evidence=evidence,
                        raw_data=normalize_raw_data(misconf),
                    )
                )

        return findings
