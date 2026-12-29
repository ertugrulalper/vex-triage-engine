"""Race-resistant private file I/O helpers shared by exporters, cache, and parsers."""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import sys
import uuid
from pathlib import Path
from typing import Final

_PRIVATE_FILE_MODE: Final[int] = 0o600
_READ_CHUNK_BYTES: Final[int] = 65_536
_O_CLOEXEC: Final[int] = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: Final[int] = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY: Final[int] = getattr(os, "O_DIRECTORY", 0)

SUPPORTS_DIR_FD: Final[bool] = (
    os.name == "posix"
    and os.open in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.lstat in os.supports_dir_fd
    and _O_DIRECTORY != 0
)

_MAX_FILENAME_BYTES: Final[int] = 255
_SYMLINK_ERRNOS: Final[frozenset[int]] = frozenset(
    {
        errno.ELOOP,
        errno.EMLINK,
        getattr(errno, "EFTYPE", errno.ELOOP),
    }
)
_DARWIN_SYSTEM_ROOT_LINKS: Final[frozenset[Path]] = frozenset(
    {
        Path("/tmp"),  # noqa: S108 - OS root symlink whitelist check only
        Path("/var"),
        Path("/etc"),
    }
)


def validate_path_string(path: Path) -> None:
    """Reject empty paths and embedded NUL bytes."""
    raw = str(path)
    if "\x00" in raw or not raw.strip():
        msg = "Output file path is invalid."
        raise ValueError(msg)


def validate_leaf_name(name: str) -> None:
    """Reject empty names, dot-segments, separators, control characters, and oversized names."""
    if name in {"", ".", ".."}:
        msg = "Output file name is invalid."
        raise ValueError(msg)
    if "/" in name or "\\" in name or os.sep in name:
        msg = "Output file name must not contain path separators."
        raise ValueError(msg)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        msg = "Output file name must not contain control characters."
        raise ValueError(msg)
    if len(name.encode("utf-8", errors="surrogatepass")) > _MAX_FILENAME_BYTES - 48:
        msg = "Output file name is too long."
        raise ValueError(msg)


def _lexical_absolute(path: Path) -> Path:
    """Compute a normalized absolute Path without resolving or following any symlinks."""
    anchored = path if path.is_absolute() else (Path.cwd() / path)
    anchor = Path(anchored.anchor)
    stack: list[str] = []
    for part in anchored.parts[1:]:
        if not part or part == ".":
            continue
        if part == "..":
            if stack:
                stack.pop()
        else:
            stack.append(part)
    result = anchor
    for item in stack:
        result /= item
    return result


def _is_allowed_system_ancestor_link(component: Path, *, is_final: bool) -> bool:
    """Allow macOS top-level OS symlinks (/tmp, /var, /etc) only as intermediate ancestors."""
    return not is_final and sys.platform == "darwin" and component in _DARWIN_SYSTEM_ROOT_LINKS


def _check_existing_target(mode: int, path: Path) -> None:
    if stat.S_ISLNK(mode):
        msg = f"Refusing to write through symlink: '{path}'."
        raise ValueError(msg)
    if stat.S_ISDIR(mode):
        msg = f"Output path is a directory, not a file: '{path}'."
        raise ValueError(msg)
    if not stat.S_ISREG(mode):
        msg = f"Refusing to overwrite non-regular file: '{path}'."
        raise ValueError(msg)


def reject_symlinked_components(path: Path, *, label: str) -> Path:
    """Return the lexical absolute path, rejecting symlinks in the target or any ancestor."""
    absolute = _lexical_absolute(path)
    parts = absolute.parts[1:]
    current = Path(absolute.anchor)
    for idx, part in enumerate(parts):
        current /= part
        is_final = idx == (len(parts) - 1)
        try:
            st = current.lstat()
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode) and not _is_allowed_system_ancestor_link(
            current,
            is_final=is_final,
        ):
            msg = f"Refusing to use {label} traversing a symlink: '{current}'."
            raise ValueError(msg)
    return absolute


def open_directory_nofollow(path: Path, *, label: str) -> int:
    """Open a directory file descriptor, refusing a symlink as the final component."""
    try:
        return os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (*_SYMLINK_ERRNOS, errno.ENOTDIR):
            msg = f"Refusing to use {label} that is a symlink or not a directory: '{path}'."
            raise ValueError(msg) from None
        raise


def write_private_file(path: Path, content: str, *, nofollow_parent: bool = False) -> Path:
    """Atomically write UTF-8 text to ``path`` with ``0o600`` permissions set at creation.

    The temporary file is created exclusively (``O_EXCL | O_NOFOLLOW``) inside the target
    directory with mode ``0o600`` so no permissive window ever exists. On POSIX the parent
    directory is pinned via a directory file descriptor, so a concurrent swap of the parent
    path cannot redirect the write. Symlink, directory, and special-file targets are rejected;
    the final rename replaces (never follows) the destination entry. With ``nofollow_parent``
    a symlinked parent directory is refused as well.
    """
    validate_path_string(path)
    validate_leaf_name(path.name)

    if nofollow_parent:
        reject_symlinked_components(path.parent, label="parent directory")

    parent = path.parent
    if parent.is_symlink() and nofollow_parent:
        msg = f"Refusing to use directory that is a symlink: '{parent}'."
        raise ValueError(msg)
    parent.mkdir(parents=True, exist_ok=True)

    if not SUPPORTS_DIR_FD:
        if nofollow_parent and parent.is_symlink():
            msg = f"Refusing to use directory that is a symlink: '{parent}'."
            raise ValueError(msg)
        return _write_private_file_portable(path, content)

    if nofollow_parent:
        dir_fd = open_directory_nofollow(parent, label="directory")
    else:
        dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        try:
            existing = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        else:
            _check_existing_target(existing.st_mode, path)

        tmp_name = f".{path.name}.{uuid.uuid4().hex}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        fd = os.open(tmp_name, flags, _PRIVATE_FILE_MODE, dir_fd=dir_fd)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, _PRIVATE_FILE_MODE)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.rename(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise
    finally:
        os.close(dir_fd)
    return path


def _write_private_file_portable(path: Path, content: str) -> Path:
    """Path-based fallback for platforms without ``dir_fd`` support."""
    if path.is_symlink() or path.exists():
        _check_existing_target(path.lstat().st_mode, path)

    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(tmp_path, flags, _PRIVATE_FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return path


def read_regular_file_bounded(
    path: Path,
    *,
    max_bytes: int,
    follow_symlinks: bool = True,
) -> bytes:
    """Read at most ``max_bytes`` from a regular file, checking size before AND while reading.

    The file is opened non-blocking (so FIFOs cannot hang the process), verified to be a
    regular file via ``fstat`` on the opened descriptor, checked against ``st_size <= max_bytes``
    prior to reading, and read in bounded chunks capped at ``max_bytes + 1`` so a file growing
    concurrently after ``fstat`` can never bypass the size limit.
    """
    flags = os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC
    if not follow_symlinks:
        flags |= _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if not follow_symlinks and _O_NOFOLLOW and exc.errno in _SYMLINK_ERRNOS:
            msg = "Refusing to read through a symlink."
            raise ValueError(msg) from None
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            msg = "Path is not a regular file."
            raise ValueError(msg)
        if st.st_size > max_bytes:
            raise OverflowError(st.st_size)

        chunks: list[bytes] = []
        total = 0
        limit_plus_one = max_bytes + 1
        while total < limit_plus_one:
            to_read = min(_READ_CHUNK_BYTES, limit_plus_one - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise OverflowError(total)
    finally:
        os.close(fd)

    return b"".join(chunks)
