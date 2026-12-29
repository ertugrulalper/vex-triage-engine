"""SARIF 2.1.0 report parser (Semgrep, CodeQL, Snyk, Checkov, Bandit, Gitleaks, etc.)."""

from __future__ import annotations

import math
from typing import Any, ClassVar, Final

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

_SARIF_LEVEL_MAP: Final[dict[str, Severity]] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def _parse_security_severity(raw_value: object) -> tuple[Severity | None, float | None]:
    """Map SARIF properties.security-severity (CVSS 0.0-10.0) into a normalized Severity."""
    if raw_value is None or isinstance(raw_value, bool):
        return None, None

    score: float | None = None
    if isinstance(raw_value, int | float):
        score = float(raw_value)
    elif isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if cleaned:
            try:
                score = float(cleaned)
            except ValueError:
                score = None

    if score is None or not math.isfinite(score) or score < 0.0:
        return None, None

    if score >= 9.0:
        return Severity.CRITICAL, score
    if score >= 7.0:
        return Severity.HIGH, score
    if score >= 4.0:
        return Severity.MEDIUM, score
    if score >= 0.1:
        return Severity.LOW, score
    return Severity.INFO, score


def _severity_from_sarif_level(raw_level: object) -> Severity:
    """Map SARIF result/rule level strings into Severity with SARIF-specific semantics."""
    cleaned = clean_str(raw_level)
    if cleaned is None:
        return Severity.UNKNOWN
    mapped = _SARIF_LEVEL_MAP.get(cleaned.lower())
    if mapped is not None:
        return mapped
    return Severity.from_raw(cleaned)


def _extract_message_text(obj: object) -> str | None:
    """Extract text or markdown from a SARIF multiformatMessageString object."""
    msg = as_dict(obj)
    if msg is None:
        return clean_str(obj)
    return clean_str(msg.get("text")) or clean_str(msg.get("markdown"))


def _index_rules(
    driver: dict[str, Any],
    extensions: list[Any],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Index rules by id across tool.driver and tool.extensions, preserving driver order."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    driver_rules_list: list[dict[str, Any]] = []

    for rule_obj in as_list(driver.get("rules")):
        rule = as_dict(rule_obj)
        if rule is None:
            continue
        driver_rules_list.append(rule)
        rule_id = clean_str(rule.get("id"))
        if rule_id is not None:
            rules_by_id[rule_id] = rule

    for ext_obj in extensions:
        ext = as_dict(ext_obj)
        if ext is None:
            continue
        for rule_obj in as_list(ext.get("rules")):
            rule = as_dict(rule_obj)
            if rule is None:
                continue
            rule_id = clean_str(rule.get("id"))
            if rule_id is not None and rule_id not in rules_by_id:
                rules_by_id[rule_id] = rule

    return rules_by_id, driver_rules_list


def _extract_location_and_snippet(
    result: dict[str, Any],
) -> tuple[str | None, str | None, dict[str, int] | None, str | None]:
    """Extract formatted physical location, code snippet, region lines, and logical component."""
    location_str: str | None = None
    snippet_text: str | None = None
    region_info: dict[str, int] | None = None
    component: str | None = None

    for loc_obj in as_list(result.get("locations")):
        loc = as_dict(loc_obj)
        if loc is None:
            continue

        if component is None:
            for logical_obj in as_list(loc.get("logicalLocations")):
                logical = as_dict(logical_obj)
                if logical is not None:
                    component = clean_str(logical.get("fullyQualifiedName")) or clean_str(
                        logical.get("name")
                    )
                    if component is not None:
                        break

        physical = as_dict(loc.get("physicalLocation"))
        if physical is None:
            continue

        artifact = as_dict(physical.get("artifactLocation")) or {}
        uri = clean_str(artifact.get("uri"))
        region = as_dict(physical.get("region")) or {}

        start_line = region.get("startLine")
        end_line = region.get("endLine")
        valid_start = (
            start_line
            if isinstance(start_line, int) and not isinstance(start_line, bool) and start_line > 0
            else None
        )
        valid_end = (
            end_line
            if isinstance(end_line, int) and not isinstance(end_line, bool) and end_line > 0
            else None
        )

        if uri is not None:
            location_str = f"{uri}:{valid_start}" if valid_start is not None else uri

        snippet = as_dict(region.get("snippet"))
        if snippet is not None:
            snippet_text = clean_str(snippet.get("text"))

        if valid_start is not None:
            region_info = {"start_line": valid_start}
            if valid_end is not None:
                region_info["end_line"] = valid_end

        if location_str is not None or snippet_text is not None:
            break

    return location_str, snippet_text, region_info, component


def _collect_tags(*prop_dicts: dict[str, Any]) -> list[str]:
    """Collect deduplicated string tags from result and rule properties."""
    tags: list[str] = []
    seen: set[str] = set()
    for props in prop_dicts:
        for raw_tag in as_list(props.get("tags")):
            tag = clean_str(raw_tag)
            if tag is not None and tag not in seen:
                seen.add(tag)
                tags.append(tag)
    return tags


class SarifParser(BaseParser):
    """Parser for SARIF 2.1.0 security analysis logs.

    Each finding's ``scanner`` field is set to ``"sarif:<tool_name>"`` (lowercased) when
    ``run.tool.driver.name`` is present, or ``"sarif"`` otherwise, while preserving the
    original tool metadata in ``evidence``.
    """

    name: ClassVar[str] = "sarif"
    display_name: ClassVar[str] = "SARIF v2.1.0"
    description: ClassVar[str] = (
        "Universal SARIF 2.1.0 logs (Semgrep, CodeQL, Snyk, Checkov, Bandit, Gitleaks)"
    )
    supported_extensions: ClassVar[tuple[str, ...]] = (".sarif", ".json")

    def can_parse(self, data: object) -> bool:
        """Detect SARIF 2.1.x payloads by runs list plus version or $schema signature."""
        root = as_dict(data)
        if root is None or not isinstance(root.get("runs"), list):
            return False

        version = clean_str(root.get("version"))
        if version is not None and version.startswith("2.1"):
            return True

        schema = clean_str(root.get("$schema"))
        return schema is not None and "sarif" in schema.lower()

    def parse(self, data: object) -> list[NormalizedFinding]:
        """Parse SARIF 2.1.0 runs and results into NormalizedFinding objects."""
        root = as_dict(data)
        if root is None:
            return []

        findings: list[NormalizedFinding] = []
        for run_obj in as_list(root.get("runs")):
            run = as_dict(run_obj)
            if run is None:
                continue

            tool = as_dict(run.get("tool")) or {}
            driver = as_dict(tool.get("driver")) or {}
            extensions = as_list(tool.get("extensions"))

            tool_name = clean_str(driver.get("name"))
            tool_version = clean_str(driver.get("semanticVersion")) or clean_str(
                driver.get("version")
            )
            scanner_label = f"sarif:{tool_name.lower()}" if tool_name else self.name

            rules_by_id, driver_rules = _index_rules(driver, extensions)

            for result_obj in as_list(run.get("results")):
                result = as_dict(result_obj)
                if result is None:
                    continue

                rule_ref = as_dict(result.get("rule")) or {}
                rule_id = clean_str(result.get("ruleId")) or clean_str(rule_ref.get("id"))
                rule = rules_by_id.get(rule_id) if rule_id is not None else None

                if rule is None:
                    rule_index = result.get("ruleIndex")
                    if (
                        isinstance(rule_index, int)
                        and not isinstance(rule_index, bool)
                        and 0 <= rule_index < len(driver_rules)
                    ):
                        rule = driver_rules[rule_index]
                        rule_id = rule_id or clean_str(rule.get("id"))

                rule = rule or {}
                effective_id = rule_id or "SARIF-UNKNOWN"

                result_props = as_dict(result.get("properties")) or {}
                rule_props = as_dict(rule.get("properties")) or {}
                default_cfg = as_dict(rule.get("defaultConfiguration")) or {}

                message_text = _extract_message_text(result.get("message"))
                short_desc = _extract_message_text(rule.get("shortDescription"))
                full_desc = _extract_message_text(rule.get("fullDescription"))

                first_message_line = message_text.splitlines()[0].strip() if message_text else None
                title = (
                    short_desc or clean_str(rule.get("name")) or first_message_line or effective_id
                )
                description = full_desc or short_desc or message_text

                sec_sev_raw = result_props.get("security-severity")
                if sec_sev_raw is None:
                    sec_sev_raw = rule_props.get("security-severity")

                severity_from_cvss, parsed_score = _parse_security_severity(sec_sev_raw)
                if severity_from_cvss is not None:
                    severity = severity_from_cvss
                else:
                    raw_level = result.get("level")
                    if raw_level is None:
                        raw_level = default_cfg.get("level")
                    severity = _severity_from_sarif_level(raw_level)

                tags = _collect_tags(result_props, rule_props)
                cwe = (
                    extract_first_cwe(tags)
                    or extract_first_cwe(result_props.get("cwe"))
                    or extract_first_cwe(rule_props.get("cwe"))
                )

                location, snippet, region_info, component = _extract_location_and_snippet(result)

                evidence = compact_evidence(
                    {
                        "tool_name": tool_name,
                        "tool_version": tool_version,
                        "rule_id": effective_id,
                        "message": message_text,
                        "snippet": snippet,
                        "region": region_info,
                        "security_severity": parsed_score,
                        "partial_fingerprints": as_dict(result.get("partialFingerprints")),
                        "fingerprints": as_dict(result.get("fingerprints")),
                        "help_uri": clean_str(rule.get("helpUri")),
                        "tags": tags[:20] or None,
                    }
                )

                findings.append(
                    NormalizedFinding(
                        id=effective_id,
                        title=title,
                        scanner=scanner_label,
                        severity=severity,
                        description=description,
                        component=component,
                        cwe=cwe,
                        location=location,
                        evidence=evidence,
                        raw_data=normalize_raw_data(result),
                    )
                )

        return findings
