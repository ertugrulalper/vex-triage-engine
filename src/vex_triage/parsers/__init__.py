"""Multi-scanner plugin architecture and normalized vulnerability report parsers."""

from vex_triage.parsers.base import (
    BaseParser,
    ParserError,
    ReportLoadError,
    UnsupportedFormatError,
)
from vex_triage.parsers.grype import GrypeParser
from vex_triage.parsers.invicti import InvictiParser
from vex_triage.parsers.nuclei import NucleiParser
from vex_triage.parsers.registry import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    ParserRegistry,
    create_default_registry,
)
from vex_triage.parsers.sarif import SarifParser
from vex_triage.parsers.trivy import TrivyParser
from vex_triage.parsers.zap import ZapParser

__all__ = [
    "DEFAULT_MAX_FILE_SIZE_BYTES",
    "BaseParser",
    "GrypeParser",
    "InvictiParser",
    "NucleiParser",
    "ParserError",
    "ParserRegistry",
    "ReportLoadError",
    "SarifParser",
    "TrivyParser",
    "UnsupportedFormatError",
    "ZapParser",
    "create_default_registry",
]
