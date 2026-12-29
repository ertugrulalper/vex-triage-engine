"""Deterministic local file cache keyed by (fingerprint, model_name, prompt_version)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from vex_triage.engine.prompts import PROMPT_VERSION
from vex_triage.models import TriageResult

DEFAULT_CACHE_DIR: Final[Path] = Path(".vex-triage-cache")
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")


def compute_cache_key(
    fingerprint: str,
    model_name: str,
    prompt_version: str = PROMPT_VERSION,
) -> str:
    """Compute a deterministic SHA-256 hex key from finding fingerprint, model, and prompt."""
    canonical = json.dumps(
        [fingerprint, model_name, prompt_version],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_cache_dir(cache_dir: Path) -> Path:
    """Reject null bytes, filesystem roots, or symlinked cache directories."""
    raw = str(cache_dir)
    if "\x00" in raw or not raw.strip():
        msg = "Cache directory path is invalid."
        raise ValueError(msg)

    if cache_dir.exists() and cache_dir.is_symlink():
        msg = f"Refusing to use symlinked cache directory: '{cache_dir}'."
        raise ValueError(msg)

    resolved = cache_dir.resolve()
    if resolved == resolved.parent:
        msg = f"Refusing to use filesystem root as cache directory: '{resolved}'."
        raise ValueError(msg)

    return resolved


class TriageCache:
    """Atomic, restrictive-permission local JSON cache for TriageResult entries."""

    def __init__(self, cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
        self.cache_dir: Path = _validate_cache_dir(cache_dir)

    def _entry_path(self, cache_key: str) -> Path:
        if not _SHA256_HEX_RE.fullmatch(cache_key):
            msg = f"Invalid cache key format: '{cache_key}'."
            raise ValueError(msg)

        candidate = (self.cache_dir / f"{cache_key}.json").resolve()
        if candidate.parent != self.cache_dir:
            msg = f"Resolved cache path escapes cache directory: '{candidate}'."
            raise ValueError(msg)
        return candidate

    def key_for(
        self,
        fingerprint: str,
        model_name: str,
        prompt_version: str = PROMPT_VERSION,
    ) -> str:
        """Compute the deterministic cache key for a finding/model/prompt tuple."""
        return compute_cache_key(fingerprint, model_name, prompt_version)

    def get(
        self,
        fingerprint: str,
        model_name: str,
        prompt_version: str = PROMPT_VERSION,
    ) -> TriageResult | None:
        """Retrieve a validated TriageResult from cache, treating corrupt entries as misses."""
        cache_key = self.key_for(fingerprint, model_name, prompt_version)
        path = self._entry_path(cache_key)

        if not path.exists() or path.is_symlink() or not path.is_file():
            return None

        try:
            raw_text = path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
            if not isinstance(parsed, dict):
                return None
            return TriageResult.model_validate(parsed)
        except (OSError, UnicodeDecodeError, ValueError, ValidationError):
            return None

    def has(
        self,
        fingerprint: str,
        model_name: str,
        prompt_version: str = PROMPT_VERSION,
    ) -> bool:
        """Return True if a valid, uncorrupted cached result exists for this key."""
        return self.get(fingerprint, model_name, prompt_version) is not None

    def list_entries(self) -> list[Path]:
        """Return all regular SHA-256 JSON cache entry files currently stored on disk."""
        if (
            not self.cache_dir.exists()
            or self.cache_dir.is_symlink()
            or not self.cache_dir.is_dir()
        ):
            return []

        entries: list[Path] = []
        for child in sorted(self.cache_dir.iterdir()):
            if child.is_symlink() or not child.is_file():
                continue
            if child.suffix == ".json" and _SHA256_HEX_RE.fullmatch(child.stem):
                entries.append(child)
        return entries

    def clear(self) -> int:
        """Safely remove all cached JSON entries (without following symlinks) and return count."""
        if not self.cache_dir.exists():
            return 0
        if self.cache_dir.is_symlink():
            msg = f"Refusing to clear symlinked cache directory: '{self.cache_dir}'."
            raise ValueError(msg)
        if not self.cache_dir.is_dir():
            msg = f"Cache path is not a directory: '{self.cache_dir}'."
            raise ValueError(msg)

        removed = 0
        for entry in self.list_entries():
            entry.unlink(missing_ok=True)
            removed += 1

        # Clean up any stale temporary write files left behind by interrupted writes.
        for child in self.cache_dir.iterdir():
            if not child.is_symlink() and child.is_file() and child.name.endswith(".tmp"):
                child.unlink(missing_ok=True)

        # Remove the directory itself only if it is now completely empty.
        try:
            next(self.cache_dir.iterdir())
        except StopIteration:
            self.cache_dir.rmdir()

        return removed

    def put(
        self,
        fingerprint: str,
        model_name: str,
        result: TriageResult,
        prompt_version: str = PROMPT_VERSION,
    ) -> Path:
        """Atomically persist a TriageResult with 0o600 permissions on POSIX."""
        cache_key = self.key_for(fingerprint, model_name, prompt_version)
        target_path = self._entry_path(cache_key)

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            self.cache_dir.chmod(0o700)

        if target_path.exists() and target_path.is_symlink():
            msg = f"Refusing to overwrite symlinked cache entry: '{target_path}'."
            raise ValueError(msg)

        serialized = result.model_dump_json(indent=2) + "\n"
        tmp_path = self.cache_dir / f".{cache_key}.{uuid.uuid4().hex}.tmp"

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = os.open(tmp_path, flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
            if os.name == "posix":
                tmp_path.chmod(0o600)
            tmp_path.replace(target_path)
            if os.name == "posix":
                target_path.chmod(0o600)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

        return target_path
