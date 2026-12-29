"""OWASP ZAP JSON DAST report parser."""

from __future__ import annotations

from typing import Any, ClassVar, Final

from vex_triage.models import NormalizedFinding, Severity
from vex_triage.parsers.base import (
    BaseParser,
    as_dict,
    as_list,
    clean_str,
    compact_evidence,
    extract_cwe,
    normalize_raw_data,
    stringify,
)

_MAX_INSTANCES_IN_EVIDENCE: Final[int] = 10
_ZAP_RISKCODE_MAP: Final[dict[str, Severity]] = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}


def _summarize_instances(raw_instances: list[Any]) -> tuple[list[dict[str, Any]], str | None]:
    """Summarize bounded ZAP alert instances and return the first instance URI."""
    summarized: list[dict[str, Any]] = []
    first_uri: str | None = None

    for inst_obj in raw_instances:
        inst = as_dict(inst_obj)
        if inst is None:
            continue

        uri = clean_str(inst.get("uri"))
        if first_uri is None and uri is not None:
            first_uri = uri

        if len(summarized) >= _MAX_INSTANCES_IN_EVIDENCE:
            continue

        entry = compact_evidence(
            {
                "uri": uri,
                "method": clean_str(inst.get("method")),
                "param": clean_str(inst.get("param")),
                "attack": clean_str(inst.get("attack")),
                "evidence": clean_str(inst.get("evidence")),
            },
            max_str_length=500,
        )
        if entry is not None:
            summarized.append(entry)

    return summarized, first_uri


class ZapParser(BaseParser):
    """Parser for OWASP ZAP JSON DAST reports."""

    name: ClassVar[str] = "zap"
    display_name: ClassVar[str] = "OWASP ZAP"
    description: ClassVar[str] = "OWASP ZAP DAST JSON alert reports"
    supported_extensions: ClassVar[tuple[str, ...]] = (".json",)

    def can_parse(self, data: object) -> bool:
        """Detect OWASP ZAP reports by site list containing ZAP alert structures."""
        root = as_dict(data)
        if root is None:
            return False

        sites = root.get("site")
        if not isinstance(sites, list):
            return False

        if sites:
            return any(
                isinstance(site, dict) and isinstance(site.get("alerts"), list) for site in sites
            )

        program_name = clean_str(root.get("@programName"))
        return program_name is not None and "zap" in program_name.lower()

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse OWASP ZAP site alerts into NormalizedFinding objects."""
        root = as_dict(data)
        if root is None:
            return []

        findings: list[NormalizedFinding] = []
        for site_obj in as_list(root.get("site")):
            site = as_dict(site_obj)
            if site is None:
                continue

            site_name = clean_str(site.get("@name")) or clean_str(site.get("@host"))

            for alert_obj in as_list(site.get("alerts")):
                alert = as_dict(alert_obj)
                if alert is None:
                    continue

                plugin_id = stringify(alert.get("pluginid"))
                alert_ref = stringify(alert.get("alertRef"))
                name = clean_str(alert.get("name")) or clean_str(alert.get("alert"))
                finding_id = plugin_id or alert_ref or name or "ZAP-UNKNOWN"
                title = name or finding_id

                riskdesc = clean_str(alert.get("riskdesc"))
                severity = Severity.from_raw(riskdesc)
                if severity == Severity.UNKNOWN:
                    riskcode = stringify(alert.get("riskcode"))
                    if riskcode is not None:
                        severity = _ZAP_RISKCODE_MAP.get(riskcode, Severity.UNKNOWN)

                description = clean_str(alert.get("desc"))
                cwe = extract_cwe(alert.get("cweid"))

                raw_instances = as_list(alert.get("instances"))
                summarized_instances, first_uri = _summarize_instances(raw_instances)
                location = first_uri or site_name

                evidence = compact_evidence(
                    {
                        "riskdesc": riskdesc,
                        "pluginid": plugin_id,
                        "alert_ref": alert_ref,
                        "wascid": stringify(alert.get("wascid")),
                        "solution": clean_str(alert.get("solution")),
                        "reference": clean_str(alert.get("reference")),
                        "instance_count": len(raw_instances) if raw_instances else None,
                        "instances": summarized_instances or None,
                    }
                )

                findings.append(
                    NormalizedFinding(
                        id=finding_id,
                        title=title,
                        scanner=self.name,
                        severity=severity,
                        description=description,
                        component=site_name,
                        cwe=cwe,
                        location=location,
                        evidence=evidence,
                        raw_data=normalize_raw_data(alert),
                    )
                )

        return findings
