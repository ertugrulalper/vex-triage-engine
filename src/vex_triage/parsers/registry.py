"""Priority-ordered scanner parser registry with JSON/JSONL loading and size guards."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from vex_triage.fsutil import read_regular_file_bounded
from vex_triage.models import NormalizedFinding
from vex_triage.parsers.base import (
    BaseParser,
    ParserError,
    ReportLoadError,
    UnsupportedFormatError,
)
from vex_triage.parsers.grype import GrypeParser
from vex_triage.parsers.invicti import InvictiParser
from vex_triage.parsers.nuclei import NucleiParser
from vex_triage.parsers.sarif import SarifParser
from vex_triage.parsers.trivy import TrivyParser
from vex_triage.parsers.zap import ZapParser

DEFAULT_MAX_FILE_SIZE_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MiB


def _build_default_parsers() -> tuple[BaseParser, ...]:
    """Instantiate built-in parsers in deterministic schema-strictness priority order."""
    return (
        SarifParser(),
        TrivyParser(),
        ZapParser(),
        GrypeParser(),
        NucleiParser(),
        InvictiParser(),
    )


class ParserRegistry:
    """Registry managing scanner report parsers, auto-detection, and safe file loading."""

    def __init__(
        self,
        parsers: Sequence[BaseParser] | None = None,
        *,
        max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    ) -> None:
        if max_file_size_bytes <= 0:
            msg = f"max_file_size_bytes must be positive, got {max_file_size_bytes}."
            raise ValueError(msg)

        self.max_file_size_bytes = max_file_size_bytes
        self._parsers: dict[str, BaseParser] = {}

        initial_parsers = _build_default_parsers() if parsers is None else parsers
        for parser in initial_parsers:
            self.register(parser)

    def register(self, parser: BaseParser) -> None:
        """Register a parser instance keyed by its canonical lowercase name."""
        key = parser.name.strip().lower()
        if not key:
            msg = "Parser name must be a non-empty string."
            raise ValueError(msg)
        self._parsers[key] = parser

    def list_parsers(self) -> list[BaseParser]:
        """Return all registered parsers in priority detection order."""
        return list(self._parsers.values())

    def get_parser(self, name: str) -> BaseParser:
        """Look up a registered parser by canonical key, raising ParserError if unknown."""
        normalized = name.strip().lower()
        parser = self._parsers.get(normalized)
        if parser is None:
            available = ", ".join(self._parsers.keys())
            msg = f"Unknown scanner parser '{name}'. Available parsers: {available}."
            raise ParserError(msg)
        return parser

    def detect_parser(self, data: object) -> BaseParser:
        """Return the highest-priority registered parser that matches the decoded payload."""
        for parser in self._parsers.values():
            if parser.can_parse(data):
                return parser

        available = ", ".join(self._parsers.keys())
        msg = (
            "Unable to auto-detect scanner report format from input payload. "
            f"Supported scanners: {available}."
        )
        raise UnsupportedFormatError(msg)

    def load_report_data(self, path: Path) -> object:
        """Load a JSON or JSONL report file with pre-read AND while-reading size guards."""
        raw_path_str = str(path)
        if "\x00" in raw_path_str or not raw_path_str.strip():
            msg = "Report file path is invalid."
            raise ReportLoadError(msg)

        try:
            raw_bytes = read_regular_file_bounded(
                path,
                max_bytes=self.max_file_size_bytes,
                follow_symlinks=True,
            )
        except FileNotFoundError:
            msg = f"Report file not found: '{path}'."
            raise ReportLoadError(msg) from None
        except (IsADirectoryError, ValueError):
            msg = f"Report path is not a regular file: '{path}'."
            raise ReportLoadError(msg) from None
        except OverflowError as exc:
            observed = exc.args[0] if exc.args else f">{self.max_file_size_bytes}"
            msg = (
                f"Report file '{path.name}' ({observed} bytes) exceeds maximum allowed "
                f"size of {self.max_file_size_bytes} bytes."
            )
            raise ReportLoadError(msg) from None
        except OSError as exc:
            msg = f"Failed to read report file '{path.name}': {exc.strerror or type(exc).__name__}"
            raise ReportLoadError(msg) from None

        try:
            raw_text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            msg = f"Report file '{path.name}' is not valid UTF-8."
            raise ReportLoadError(msg) from None

        stripped = raw_text.strip()
        if not stripped:
            msg = f"Report file '{path.name}' is empty."
            raise ReportLoadError(msg)

        try:
            return json.loads(stripped)
        except RecursionError:
            msg = f"Malformed JSON in report file '{path.name}': maximum nesting depth exceeded."
            raise ReportLoadError(msg) from None
        except json.JSONDecodeError as primary_exc:
            lines = [line for line in stripped.splitlines() if line.strip()]
            if len(lines) <= 1:
                msg = f"Malformed JSON in report file '{path.name}': {primary_exc.msg}"
                raise ReportLoadError(msg) from None

            records: list[object] = []
            for line_no, line in enumerate(lines, start=1):
                try:
                    records.append(json.loads(line))
                except RecursionError:
                    msg = (
                        f"Malformed JSON/JSONL in report file '{path.name}' "
                        f"(line {line_no}): maximum nesting depth exceeded."
                    )
                    raise ReportLoadError(msg) from None
                except json.JSONDecodeError as line_exc:
                    msg = (
                        f"Malformed JSON/JSONL in report file '{path.name}' "
                        f"(line {line_no}): {line_exc.msg}"
                    )
                    raise ReportLoadError(msg) from None
            return records

    def parse_data(
        self,
        data: object,
        *,
        scanner: str | None = None,
    ) -> tuple[str, list[NormalizedFinding]]:
        """Parse an already-decoded report payload using auto-detection or an explicit scanner."""
        if scanner is None or not scanner.strip() or scanner.strip().lower() == "auto":
            parser = self.detect_parser(data)
        else:
            parser = self.get_parser(scanner)
            if not parser.can_parse(data):
                msg = (
                    f"Report payload does not match the expected schema for scanner "
                    f"'{parser.name}' ({parser.display_name})."
                )
                raise UnsupportedFormatError(msg)

        return parser.name, parser.parse(data)

    def parse_file(
        self,
        path: Path,
        scanner: str | None = None,
    ) -> tuple[str, list[NormalizedFinding]]:
        """Load and parse a scanner report file from disk."""
        data = self.load_report_data(path)
        return self.parse_data(data, scanner=scanner)


def create_default_registry(
    *,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> ParserRegistry:
    """Create a ParserRegistry pre-populated with all built-in scanner parsers."""
    return ParserRegistry(max_file_size_bytes=max_file_size_bytes)
