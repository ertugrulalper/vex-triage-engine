"""Strict workspace boundary enforcement for sandboxed MCP file operations."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Final

WORKSPACE_ROOT_ENV_VAR: Final[str] = "VEX_TRIAGE_WORKSPACE_ROOT"


class WorkspaceBoundaryError(Exception):
    """Raised when a path attempts to escape the configured workspace root or is unsafe."""


def _validate_raw_string(raw: str, *, label: str) -> str:
    """Reject empty strings and embedded null bytes."""
    if not isinstance(raw, str):
        msg = f"{label} must be a string."
        raise WorkspaceBoundaryError(msg)
    if "\x00" in raw:
        msg = f"{label} contains an illegal null byte."
        raise WorkspaceBoundaryError(msg)
    stripped = raw.strip()
    if not stripped:
        msg = f"{label} cannot be empty."
        raise WorkspaceBoundaryError(msg)
    return stripped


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
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        msg = f"Failed to resolve workspace root '{candidate}': {exc}"
        raise WorkspaceBoundaryError(msg) from exc

    if not resolved.exists():
        msg = f"Workspace root does not exist: '{resolved}'."
        raise WorkspaceBoundaryError(msg)
    if not resolved.is_dir():
        msg = f"Workspace root is not a directory: '{resolved}'."
        raise WorkspaceBoundaryError(msg)

    return resolved


class WorkspaceGuard:
    """Enforces strict canonical and symlink-aware workspace containment."""

    def __init__(self, root: Path | None = None) -> None:
        self._root: Path = resolve_workspace_root(root)

    @property
    def root(self) -> Path:
        """Canonical absolute path of the sandboxed workspace root."""
        return self._root

    def _prepare_candidate(self, raw_path: str, *, label: str) -> Path:
        """Validate raw input, reject path traversal, and anchor relative paths to root."""
        cleaned = _validate_raw_string(raw_path, label=label)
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
        """Canonicalize candidate and ensure candidate and every ancestor/symlink stay in root."""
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

        # Inspect every path component from candidate up to the workspace root so no
        # intermediate symlink can hop outside the workspace or point to a broken target.
        chain: list[Path] = []
        current = candidate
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

        # Inspect from shallowest (closest to root) down to candidate.
        for component in reversed(chain):
            comp_resolved = component.resolve(strict=False)
            if not comp_resolved.is_relative_to(self._root):
                msg = (
                    f"Access denied: path component '{component.name}' in '{raw_path}' "
                    f"escapes workspace root '{self._root}'."
                )
                raise WorkspaceBoundaryError(msg)

            if component.is_symlink():
                try:
                    raw_link_target = component.readlink()
                except OSError as exc:
                    msg = f"Unable to inspect symlink '{component.name}' in '{raw_path}': {exc}"
                    raise WorkspaceBoundaryError(msg) from exc

                hop_target = (
                    raw_link_target
                    if raw_link_target.is_absolute()
                    else (component.parent / raw_link_target)
                )
                hop_resolved = hop_target.resolve(strict=False)
                if not hop_resolved.is_relative_to(self._root):
                    msg = (
                        f"Access denied: symlink '{component.name}' in '{raw_path}' "
                        f"points outside workspace root '{self._root}'."
                    )
                    raise WorkspaceBoundaryError(msg)

                if for_write_dir and not component.exists():
                    msg = (
                        f"Access denied: write directory '{raw_path}' traverses a broken "
                        f"symlink '{component.name}'."
                    )
                    raise WorkspaceBoundaryError(msg)

            if for_write_dir and component.exists() and not component.is_dir():
                msg = (
                    f"Invalid write directory '{raw_path}': '{component.name}' already exists "
                    "and is not a directory."
                )
                raise WorkspaceBoundaryError(msg)

        return resolved

    def resolve_read_path(self, raw_path: str) -> Path:
        """Resolve and validate an existing regular file strictly inside the workspace root."""
        candidate = self._prepare_candidate(raw_path, label="File path")
        resolved = self._verify_components_within_root(
            candidate,
            raw_path=raw_path,
            for_write_dir=False,
        )

        if resolved == self._root:
            msg = f"Path '{raw_path}' resolves to the workspace root directory, not a file."
            raise WorkspaceBoundaryError(msg)

        try:
            st = resolved.stat()
        except FileNotFoundError:
            msg = f"File not found inside workspace: '{raw_path}'."
            raise WorkspaceBoundaryError(msg) from None
        except OSError as exc:
            msg = f"Unable to access file '{raw_path}': {exc}"
            raise WorkspaceBoundaryError(msg) from exc

        if not stat.S_ISREG(st.st_mode):
            msg = f"Path '{raw_path}' is not a regular file."
            raise WorkspaceBoundaryError(msg)

        return resolved

    def resolve_write_dir(self, raw_path: str) -> Path:
        """Resolve and validate a target output/cache directory strictly inside workspace root."""
        candidate = self._prepare_candidate(raw_path, label="Directory path")
        resolved = self._verify_components_within_root(
            candidate,
            raw_path=raw_path,
            for_write_dir=True,
        )

        if resolved.exists() and not resolved.is_dir():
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
