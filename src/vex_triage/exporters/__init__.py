"""Multi-format VEX and triage report exporter registry and public exports."""

from __future__ import annotations

from typing import Final

from vex_triage.exporters.base import (
    BaseExporter,
    TriageReportBundle,
    iso_utc,
    sanitize_report_stem,
    write_secure_file,
)
from vex_triage.exporters.cyclonedx import CycloneDXExporter
from vex_triage.exporters.json_report import JsonReportExporter
from vex_triage.exporters.markdown import MarkdownExporter
from vex_triage.exporters.openvex import (
    CYCLONEDX_TO_OPENVEX_JUSTIFICATION,
    CYCLONEDX_TO_OPENVEX_STATUS,
    OPENVEX_CONTEXT,
    OpenVEXExporter,
)

_EXPORTER_REGISTRY: Final[dict[str, type[BaseExporter]]] = {
    CycloneDXExporter.format_name: CycloneDXExporter,
    OpenVEXExporter.format_name: OpenVEXExporter,
    MarkdownExporter.format_name: MarkdownExporter,
    JsonReportExporter.format_name: JsonReportExporter,
}


def list_export_formats() -> tuple[str, ...]:
    """Return all registered export format names in canonical order."""
    return tuple(_EXPORTER_REGISTRY.keys())


def get_exporter(format_name: str) -> BaseExporter:
    """Instantiate a registered exporter by name, raising ValueError if unsupported."""
    key = format_name.strip().lower()
    exporter_cls = _EXPORTER_REGISTRY.get(key)
    if exporter_cls is None:
        supported = ", ".join(_EXPORTER_REGISTRY.keys())
        msg = f"Unsupported export format '{format_name}'. Supported formats: {supported}."
        raise ValueError(msg)
    return exporter_cls()


__all__ = [
    "CYCLONEDX_TO_OPENVEX_JUSTIFICATION",
    "CYCLONEDX_TO_OPENVEX_STATUS",
    "OPENVEX_CONTEXT",
    "BaseExporter",
    "CycloneDXExporter",
    "JsonReportExporter",
    "MarkdownExporter",
    "OpenVEXExporter",
    "TriageReportBundle",
    "get_exporter",
    "iso_utc",
    "list_export_formats",
    "sanitize_report_stem",
    "write_secure_file",
]
