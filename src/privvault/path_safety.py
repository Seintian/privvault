"""Strict path safety validation and safe recursive directory traversal."""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO

from privvault.errors import PathSafetyError

MANIFEST_FILENAME = ".privvault.meta"
TEMP_FILE_PREFIX = ".pv.tmp."
ENCRYPTED_SUFFIX = ".pvf"


def validate_safe_filename(name: str) -> str:
    """Validate that `name` is a safe single filename with no traversal or path separators."""
    if not name:
        raise PathSafetyError("Filename must not be empty.")
    if "\x00" in name:
        raise PathSafetyError(f"Filename contains NUL byte: {name!r}")
    if "/" in name or "\\" in name:
        raise PathSafetyError(f"Filename must not contain path separators: {name!r}")
    if name in (".", ".."):
        raise PathSafetyError(f"Filename attempts directory traversal: {name!r}")
    if name == MANIFEST_FILENAME:
        raise PathSafetyError(f"Filename collides with reserved vault manifest: {name!r}")
    if is_temp_file(name):
        raise PathSafetyError(f"Filename collides with reserved temp file prefix: {name!r}")
    if ":" in name:
        raise PathSafetyError(f"Filename contains unsafe drive/stream colon syntax: {name!r}")
    if PurePosixPath(name).is_absolute() or PureWindowsPath(name).is_absolute():
        raise PathSafetyError(f"Filename must not be an absolute path: {name!r}")
    return name


def normalize_relative_path(rel_path: str) -> str:
    """Validate and normalize a Windows or POSIX relative path to canonical POSIX (`/`)."""
    if not rel_path:
        raise PathSafetyError("Relative path must not be empty.")
    if "\x00" in rel_path:
        raise PathSafetyError(f"Relative path contains NUL byte: {rel_path!r}")
    if rel_path.startswith(("/", "\\")):
        raise PathSafetyError(f"Path must not be absolute: {rel_path!r}")
    if PurePosixPath(rel_path).is_absolute() or PureWindowsPath(rel_path).is_absolute():
        raise PathSafetyError(f"Path must not be absolute: {rel_path!r}")
    if PureWindowsPath(rel_path).drive:
        raise PathSafetyError(f"Path must not contain a drive letter: {rel_path!r}")

    normalized = rel_path.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise PathSafetyError(f"Relative path resolves to vault root: {rel_path!r}")
    if any(p == ".." for p in parts):
        raise PathSafetyError(f"Path attempts directory traversal: {rel_path!r}")
    if any(":" in p for p in parts):
        raise PathSafetyError(f"Path contains unsafe drive/stream colon syntax: {rel_path!r}")
    return "/".join(parts)


def validate_safe_relative_path(
    rel_path: str,
    vault_root: Path,
    *,
    root_resolved: Path | None = None,
) -> Path:
    """Validate a Windows or POSIX relative path and ensure it resolves inside `vault_root`."""
    normalized = normalize_relative_path(rel_path)
    parts = normalized.split("/")

    resolved_root = root_resolved if root_resolved is not None else vault_root.resolve()
    target = (resolved_root.joinpath(*parts)).resolve()
    if not target.is_relative_to(resolved_root) or target == resolved_root:
        raise PathSafetyError(f"Path escapes vault root: {rel_path!r}")
    return target


def assert_within_vault(
    path: Path,
    vault_root: Path,
    *,
    root_resolved: Path | None = None,
) -> Path:
    """Verify that `path` (and any symlink target) does not escape `vault_root`."""
    resolved_root = root_resolved if root_resolved is not None else vault_root.resolve()
    try:
        resolved = path.resolve()
    except OSError as exc:
        raise PathSafetyError(f"Unable to resolve path safely: {path}") from exc

    if not resolved.is_relative_to(resolved_root):
        raise PathSafetyError(
            f"Path escapes vault root (possible symlink escape): {path} -> {resolved}"
        )
    return resolved


def is_temp_file(filename: str) -> bool:
    """Return True if `filename` is a privvault atomic temp file."""
    return filename.startswith(TEMP_FILE_PREFIX)


def is_manifest_file(filename: str) -> bool:
    """Return True if `filename` is the vault manifest."""
    return filename == MANIFEST_FILENAME


def _is_windows() -> bool:
    """Return True when running on Windows."""
    return os.name == "nt"


def _is_symlink_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or a Windows NTFS junction."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(callable(is_junction) and is_junction())


def unlink_file_safe(path: Path, *, missing_ok: bool = False) -> None:
    """Unlink `path`, clearing read-only attributes on Windows if necessary."""
    try:
        path.unlink(missing_ok=missing_ok)
    except PermissionError:
        if _is_windows() and not path.is_symlink() and path.exists():
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            path.unlink(missing_ok=missing_ok)
        elif not missing_ok or path.exists() or path.is_symlink():
            raise


def replace_file_safe(src: Path, dst: Path) -> None:
    """Atomically replace `dst` with `src`, clearing read-only target attributes on Windows."""
    try:
        os.replace(src, dst)
    except PermissionError:
        if _is_windows() and not dst.is_symlink() and dst.exists():
            os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
            os.replace(src, dst)
        else:
            raise


def place_file_no_overwrite(src: Path, dst: Path) -> None:
    """Atomically place `src` at `dst` without overwriting an existing file.

    Uses kernel-atomic `os.link(src, dst)` + `unlink(src)` on filesystems that support
    hard links (ext4, XFS, btrfs, APFS, NTFS) to eliminate parallel-worker TOCTOU races,
    falling back to an existence check + `replace_file_safe` on FAT32/exFAT.
    """
    if dst.exists() or dst.is_symlink():
        raise FileExistsError(f"Refusing to overwrite existing file: {dst}")
    try:
        os.link(src, dst)
    except FileExistsError:
        raise FileExistsError(f"Refusing to overwrite existing file: {dst}") from None
    except OSError:
        if dst.exists() or dst.is_symlink():
            raise FileExistsError(f"Refusing to overwrite existing file: {dst}") from None
        replace_file_safe(src, dst)
    else:
        unlink_file_safe(src, missing_ok=True)


def fsync_dir_safe(dir_path: Path) -> None:
    """Best-effort fsync of a directory entry on POSIX systems (no-op on Windows)."""
    if os.name == "nt":
        return
    try:
        dir_fd = os.open(str(dir_path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def atomic_target(
    target_path: Path,
    *,
    allow_overwrite: bool = True,
    fsync_dir: bool = False,
) -> Iterator[BinaryIO]:
    """RAII context manager for crash-safe atomic file creation or replacement.

    Opens a `0o600` sibling `.pv.tmp.*` file, flushes + `fsync`s, closes the handle
    before rename/link (required on Windows), and atomically places it at `target_path`.
    Always cleans up the temp file on any exception.
    """
    parent = target_path.parent
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=TEMP_FILE_PREFIX, dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            f_out = os.fdopen(tmp_fd, "wb")
        except BaseException:
            os.close(tmp_fd)
            raise
        with f_out:
            yield f_out
            f_out.flush()
            os.fsync(f_out.fileno())
        if allow_overwrite:
            replace_file_safe(tmp_path, target_path)
        else:
            place_file_no_overwrite(tmp_path, target_path)
        if fsync_dir:
            fsync_dir_safe(parent)
    except BaseException:
        with contextlib.suppress(OSError):
            unlink_file_safe(tmp_path, missing_ok=True)
        raise


def atomic_write_bytes(target_path: Path, data: bytes, *, fsync_dir: bool = True) -> Path:
    """Atomically write `data` to `target_path` with `0o600` temp permissions + fsync + replace."""
    with atomic_target(target_path, allow_overwrite=True, fsync_dir=fsync_dir) as f_out:
        f_out.write(data)
    return target_path


def cleanup_stale_temp_files(vault_root: Path) -> int:
    """Remove any leftover `.pv.tmp.*` temporary files from prior interrupted operations.

    Does not follow symlinks and enforces symlink escape checks.
    Returns the number of stale temp files removed.
    """
    root_resolved = vault_root.resolve()
    if not root_resolved.is_dir():
        raise NotADirectoryError(f"Vault path is not a directory: {vault_root}")

    removed = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current = Path(dirpath)
        safe_dirnames: list[str] = []
        for dname in dirnames:
            dpath = current / dname
            if _is_symlink_or_junction(dpath):
                assert_within_vault(dpath, root_resolved, root_resolved=root_resolved)
                continue
            safe_dirnames.append(dname)
        dirnames[:] = safe_dirnames

        for fname in filenames:
            if not is_temp_file(fname):
                continue
            fpath = current / fname
            if fpath.is_symlink():
                assert_within_vault(fpath, root_resolved)
                continue
            if fpath.is_file():
                unlink_file_safe(fpath, missing_ok=True)
                removed += 1
    return removed


def walk_vault_regular_files(
    vault_root: Path,
    *,
    cleanup_temps: bool = False,
) -> Iterator[Path]:
    """Recursively yield all regular non-reserved files inside `vault_root`.

    Enforces strict symlink safety:
    - Never follows symlinks into external directories.
    - Raises `PathSafetyError` if any symlink inside the vault points outside `vault_root`.
    - Skips symlinks that stay within `vault_root` (only regular files are encrypted).
    - Skips `.privvault.meta` and `.pv.tmp.*` temporary files.
    - When `cleanup_temps=True`, removes regular `.pv.tmp.*` files in the same single pass.
    """
    root_resolved = vault_root.resolve()
    if not root_resolved.is_dir():
        raise NotADirectoryError(f"Vault path is not a directory: {vault_root}")

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        # Check directory entries for symlinks escaping the vault; never recurse into symlinks.
        safe_dirnames: list[str] = []
        for dname in dirnames:
            dpath = current / dname
            if _is_symlink_or_junction(dpath):
                assert_within_vault(dpath, root_resolved, root_resolved=root_resolved)
                continue
            safe_dirnames.append(dname)
        dirnames[:] = safe_dirnames

        for fname in filenames:
            fpath = current / fname
            if fpath.is_symlink():
                assert_within_vault(fpath, root_resolved, root_resolved=root_resolved)
                continue
            if current == root_resolved and is_manifest_file(fname):
                continue
            if is_temp_file(fname):
                if cleanup_temps and fpath.is_file():
                    unlink_file_safe(fpath, missing_ok=True)
                continue
            if fpath.is_file():
                yield fpath
