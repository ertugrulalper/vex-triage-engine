"""Deterministic local file cache keyed by (fingerprint, model_name, prompt_version)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from vex_triage.engine.prompts import PROMPT_VERSION
from vex_triage.fsutil import (
    SUPPORTS_DIR_FD,
    open_directory_nofollow,
    read_regular_file_bounded,
    reject_symlinked_components,
    write_private_file,
)
from vex_triage.models import TriageResult

DEFAULT_CACHE_DIR: Final[Path] = Path(".vex-triage-cache")
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_ENTRY_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}\.json$")
_TMP_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^\.[0-9a-f]{64}\.[0-9a-f]{32}\.tmp$")
MAX_CACHE_ENTRY_BYTES: Final[int] = 1024 * 1024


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
    """Reject null bytes, filesystem roots, and symlinked cache directories or ancestors."""
    raw = str(cache_dir)
    if "\x00" in raw or not raw.strip():
        msg = "Cache directory path is invalid."
        raise ValueError(msg)

    absolute = reject_symlinked_components(cache_dir, label="cache directory")
    if absolute == Path(absolute.anchor):
        msg = f"Refusing to use filesystem root as cache directory: '{absolute}'."
        raise ValueError(msg)

    try:
        st = absolute.lstat()
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode):
            msg = f"Refusing to use symlinked cache directory: '{cache_dir}'."
            raise ValueError(msg)
        if not stat.S_ISDIR(st.st_mode):
            msg = f"Cache path exists and is not a directory: '{cache_dir}'."
            raise ValueError(msg)

    return absolute


class TriageCache:
    """Atomic, restrictive-permission local JSON cache for TriageResult entries."""

    def __init__(self, cache_dir: Path = DEFAULT_CACHE_DIR) -> None:
        self.cache_dir: Path = _validate_cache_dir(cache_dir)

    def _entry_path(self, cache_key: str) -> Path:
        if not _SHA256_HEX_RE.fullmatch(cache_key):
            msg = f"Invalid cache key format: '{cache_key}'."
            raise ValueError(msg)

        # The key is strictly validated hex, so the joined path cannot escape cache_dir.
        # Deliberately not resolve()d: a symlinked entry must stay detectable, not followed.
        return self.cache_dir / f"{cache_key}.json"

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

        try:
            raw = read_regular_file_bounded(
                path,
                max_bytes=MAX_CACHE_ENTRY_BYTES,
                follow_symlinks=False,
            )
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                return None
            return TriageResult.model_validate(parsed)
        except (OSError, OverflowError, RecursionError, ValueError, ValidationError):
            # Missing, symlinked, special, oversized, or corrupt entries are plain cache misses.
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
            if _ENTRY_NAME_RE.fullmatch(child.name) and _is_plain_file(child):
                entries.append(child)
        return entries

    def clear(self) -> int:
        """Remove cached entries and stale temp files without following symlinks.

        Only files matching the cache's own naming scheme are touched, so pointing the cache
        at a directory containing unrelated data never deletes that data. Returns the number
        of cache entries removed.
        """
        if self.cache_dir.is_symlink():
            msg = f"Refusing to clear symlinked cache directory: '{self.cache_dir}'."
            raise ValueError(msg)
        if not self.cache_dir.exists():
            return 0
        if not self.cache_dir.is_dir():
            msg = f"Cache path is not a directory: '{self.cache_dir}'."
            raise ValueError(msg)

        removed = self._clear_via_dir_fd() if SUPPORTS_DIR_FD else self._clear_portable()

        # Remove the directory itself only if it is now completely empty (rmdir never
        # follows a symlink and fails on a non-empty directory).
        with contextlib.suppress(OSError):
            self.cache_dir.rmdir()

        return removed

    def _clear_via_dir_fd(self) -> int:
        """Delete entries relative to a pinned, no-follow directory descriptor."""
        removed = 0
        dir_fd = open_directory_nofollow(self.cache_dir, label="cache directory")
        try:
            with os.scandir(dir_fd) as scanner:
                names = [
                    entry.name
                    for entry in scanner
                    if entry.is_file(follow_symlinks=False)
                    and (_ENTRY_NAME_RE.fullmatch(entry.name) or _TMP_NAME_RE.fullmatch(entry.name))
                ]
            for name in names:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                if _ENTRY_NAME_RE.fullmatch(name):
                    removed += 1
        finally:
            os.close(dir_fd)
        return removed

    def _clear_portable(self) -> int:
        removed = 0
        for child in sorted(self.cache_dir.iterdir()):
            if not (_ENTRY_NAME_RE.fullmatch(child.name) or _TMP_NAME_RE.fullmatch(child.name)):
                continue
            if not _is_plain_file(child):
                continue
            child.unlink(missing_ok=True)
            if _ENTRY_NAME_RE.fullmatch(child.name):
                removed += 1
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

        if self.cache_dir.is_symlink():
            msg = f"Refusing to use symlinked cache directory: '{self.cache_dir}'."
            raise ValueError(msg)
        self.cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            dir_fd = open_directory_nofollow(self.cache_dir, label="cache directory")
            try:
                os.fchmod(dir_fd, 0o700)
            finally:
                os.close(dir_fd)

        serialized = result.model_dump_json(indent=2) + "\n"
        return write_private_file(target_path, serialized, nofollow_parent=True)


def _is_plain_file(path: Path) -> bool:
    """Return True only for regular files that are not symlinks (never follows links)."""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False
