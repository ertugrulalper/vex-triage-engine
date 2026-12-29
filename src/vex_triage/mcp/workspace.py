"""Strict workspace boundary enforcement for sandboxed MCP file operations."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Final

from vex_triage.fsutil import reject_symlinked_components

WORKSPACE_ROOT_ENV_VAR: Final[str] = "VEX_TRIAGE_WORKSPACE_ROOT"


class WorkspaceBoundaryError(Exception):
    """Raised when a path attempts to escape the configured workspace root or is unsafe."""


def _validate_raw_string(raw: str, *, label: str) -> str:
    """Reject empty strings, embedded null bytes, and ASCII control characters."""
    if not isinstance(raw, str):
        msg = f"{label} must be a string."
        raise WorkspaceBoundaryError(msg)
    if "\x00" in raw:
        msg = f"{label} contains an illegal null byte."
        raise WorkspaceBoundaryError(msg)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        msg = f"{label} contains illegal control characters."
        raise WorkspaceBoundaryError(msg)
    stripped = raw.strip()
    if not stripped:
        msg = f"{label} cannot be empty."
        raise WorkspaceBoundaryError(msg)
    return stripped


def _has_trailing_slash(raw: str) -> bool:
    cleaned = raw.strip()
    return len(cleaned) > 1 and cleaned.endswith(("/", "\\"))


def resolve_workspace_root(workspace_root: Path | str | None = None) -> Path:
    """Resolve the canonical workspace root from explicit argument, env var, or cwd."""
    candidate: Path
    if workspace_root is not None:
        raw_str = _validate_raw_string(str(workspace_root), label="Workspace root")
        candidate = Path(raw_str)
    else:
        env_value = os.environ.get(WORKSPACE_ROOT_ENV_VAR)
        if env_value is not None and env_value.strip():
            raw_str = _validate_raw_string(env_value, label=WORKSPACE_ROOT_ENV_VAR)
            candidate = Path(raw_str)
        else:
            candidate = Path.cwd()

    try:
        reject_symlinked_components(candidate, label="workspace root")
    except ValueError as exc:
        raise WorkspaceBoundaryError(str(exc)) from None

    try:
        st = candidate.lstat()
    except FileNotFoundError:
        msg = f"Workspace root does not exist: '{candidate}'."
        raise WorkspaceBoundaryError(msg) from None
    except OSError as exc:
        msg = f"Failed to inspect workspace root '{candidate}': {exc}"
        raise WorkspaceBoundaryError(msg) from exc

    if stat.S_ISLNK(st.st_mode):
        msg = f"Workspace root must not be a symlink: '{candidate}'."
        raise WorkspaceBoundaryError(msg)
    if not stat.S_ISDIR(st.st_mode):
        msg = f"Workspace root is not a directory: '{candidate}'."
        raise WorkspaceBoundaryError(msg)

    try:
        return candidate.resolve(strict=True)
    except OSError as exc:
        msg = f"Failed to resolve workspace root '{candidate}': {exc}"
        raise WorkspaceBoundaryError(msg) from exc


class WorkspaceGuard:
    """Enforces strict canonical and symlink-free workspace containment."""

    def __init__(self, root: Path | None = None) -> None:
        self._root: Path = resolve_workspace_root(root)

    @property
    def root(self) -> Path:
        """Canonical absolute path of the sandboxed workspace root."""
        return self._root

    def _prepare_candidate(
        self,
        raw_path: str,
        *,
        label: str,
        reject_trailing_slash: bool,
    ) -> Path:
        """Validate raw input, reject trailing slashes and traversal, and anchor to root."""
        cleaned = _validate_raw_string(raw_path, label=label)
        if reject_trailing_slash and _has_trailing_slash(cleaned):
            msg = f"{label} '{raw_path}' must not have a trailing slash."
            raise WorkspaceBoundaryError(msg)

        # Explicitly reject raw '..' segments even before Path normalization.
        normalized_seps = cleaned.replace("\\", "/")
        raw_segments = [seg for seg in normalized_seps.split("/") if seg]
        if ".." in raw_segments:
            msg = f"{label} '{raw_path}' contains forbidden path traversal ('..')."
            raise WorkspaceBoundaryError(msg)

        parsed = Path(cleaned)
        if ".." in parsed.parts:
            msg = f"{label} '{raw_path}' contains forbidden path traversal ('..')."
            raise WorkspaceBoundaryError(msg)

        if parsed.is_absolute():
            return parsed
        return self._root / parsed

    def _verify_components_within_root(
        self,
        candidate: Path,
        *,
        raw_path: str,
        for_write_dir: bool,
    ) -> Path:
        """Canonicalize candidate and reject any escape, symlink, or non-directory ancestor."""
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            msg = f"Unable to resolve path '{raw_path}': {exc}"
            raise WorkspaceBoundaryError(msg) from exc

        if not resolved.is_relative_to(self._root):
            msg = (
                f"Access denied: path '{raw_path}' resolves outside workspace root '{self._root}'."
            )
            raise WorkspaceBoundaryError(msg)

        # Reject symlinks anywhere along the lexical path (including symlinked parent
        # directories above or inside the workspace, and symlinked target files/dirs).
        try:
            lexical_abs = reject_symlinked_components(candidate, label="workspace path")
        except ValueError as exc:
            raise WorkspaceBoundaryError(f"Access denied: {exc}") from None

        # Walk from candidate up to workspace root to verify ancestry and ensure all
        # existing intermediate ancestors are real directories (never files, FIFOs, etc.).
        chain: list[Path] = []
        current = lexical_abs
        reached_root = False
        while True:
            current_resolved = current.resolve(strict=False)
            if current_resolved == self._root:
                reached_root = True
                break
            chain.append(current)
            parent = current.parent
            if parent == current:
                break
            current = parent

        if not reached_root:
            msg = (
                f"Access denied: path '{raw_path}' does not descend from workspace root "
                f"'{self._root}'."
            )
            raise WorkspaceBoundaryError(msg)

        for idx, component in enumerate(reversed(chain)):
            is_leaf = idx == (len(chain) - 1)
            try:
                st = component.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                msg = f"Unable to inspect path component '{component.name}' in '{raw_path}': {exc}"
                raise WorkspaceBoundaryError(msg) from exc

            if stat.S_ISLNK(st.st_mode):
                msg = f"Access denied: symlink '{component.name}' in '{raw_path}' is not permitted."
                raise WorkspaceBoundaryError(msg)

            if (not is_leaf or for_write_dir) and not stat.S_ISDIR(st.st_mode):
                msg = (
                    f"Invalid path '{raw_path}': '{component.name}' exists and is not a directory."
                )
                raise WorkspaceBoundaryError(msg)

        return resolved

    def resolve_read_path(self, raw_path: str) -> Path:
        """Resolve and validate an existing regular file strictly inside the workspace root."""
        candidate = self._prepare_candidate(
            raw_path,
            label="File path",
            reject_trailing_slash=True,
        )
        resolved = self._verify_components_within_root(
            candidate,
            raw_path=raw_path,
            for_write_dir=False,
        )

        if resolved == self._root:
            msg = f"Path '{raw_path}' resolves to the workspace root directory, not a file."
            raise WorkspaceBoundaryError(msg)

        try:
            st = resolved.lstat()
        except FileNotFoundError:
            msg = f"File not found inside workspace: '{raw_path}'."
            raise WorkspaceBoundaryError(msg) from None
        except OSError as exc:
            msg = f"Unable to access file '{raw_path}': {exc}"
            raise WorkspaceBoundaryError(msg) from exc

        if stat.S_ISLNK(st.st_mode):
            msg = f"Access denied: path '{raw_path}' is a symlink."
            raise WorkspaceBoundaryError(msg)
        if not stat.S_ISREG(st.st_mode):
            msg = f"Path '{raw_path}' is not a regular file."
            raise WorkspaceBoundaryError(msg)

        return resolved

    def resolve_write_dir(self, raw_path: str) -> Path:
        """Resolve and validate a target output/cache directory strictly inside workspace root."""
        candidate = self._prepare_candidate(
            raw_path,
            label="Directory path",
            reject_trailing_slash=True,
        )
        resolved = self._verify_components_within_root(
            candidate,
            raw_path=raw_path,
            for_write_dir=True,
        )

        try:
            st = resolved.lstat()
        except FileNotFoundError:
            return resolved
        except OSError as exc:
            msg = f"Unable to inspect write directory '{raw_path}': {exc}"
            raise WorkspaceBoundaryError(msg) from exc

        if stat.S_ISLNK(st.st_mode):
            msg = f"Write target '{raw_path}' must not be a symlink."
            raise WorkspaceBoundaryError(msg)
        if not stat.S_ISDIR(st.st_mode):
            msg = f"Write target '{raw_path}' exists and is not a directory."
            raise WorkspaceBoundaryError(msg)

        return resolved

    def relative_display(self, path: Path) -> str:
        """Format an in-workspace path as a clean POSIX workspace-relative string."""
        resolved = path.resolve(strict=False)
        try:
            rel = resolved.relative_to(self._root)
        except ValueError:
            return resolved.name
        as_posix = rel.as_posix()
        return as_posix if as_posix else "."
