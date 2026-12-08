"""Strict path safety validation and safe recursive directory traversal."""

from __future__ import annotations

import contextlib
import errno
import os
import re
import stat
import struct
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO

from privvault.errors import InvalidStateTransitionError, PathSafetyError

MANIFEST_FILENAME = ".privvault.meta"
MANIFEST_BACKUP_FILENAME = ".privvault.meta.bak"
LOCK_FILENAME = ".privvault.lock"
TEMP_FILE_PREFIX = ".pv.tmp."
ENCRYPTED_SUFFIX = ".pvf"
MAX_VAULT_DEPTH = 128

# Cross-platform conservative filename guards (Windows reserved devices & forbidden chars)
_WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
    }
)
_WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')

# Linux Btrfs/ext4 NOCOW ioctl constants (<linux/fs.h>)
_FS_IOC_GETFLAGS = 0x80086601
_FS_IOC_SETFLAGS = 0x40086601
_FS_NOCOW_FL = 0x00800000
_SHRED_CHUNK_SIZE = 64 * 1024

# Dangerous system path blocklist for accidental self-ransomware protection
_POSIX_EXACT_BLOCKED = frozenset(
    {
        "/",
        "/home",
        "/Users",
        "/root",
        "/var",
        "/private",
        "/private/var",
        "/tmp",  # noqa: S108 - blocklist entry, not creating temp files
        "/private/tmp",
        "/opt",
        "/mnt",
        "/media",
        "/Volumes",
    }
)
_POSIX_SUBTREE_BLOCKED_RE = re.compile(
    r"^/(?:bin|sbin|usr|etc|lib|lib64|sys|proc|dev|boot|System|Library|Applications|private/etc)(?:/|$)"
)
_WINDOWS_EXACT_BLOCKED = frozenset({"users", "documents and settings"})
_WINDOWS_SUBTREE_BLOCKED_RE = re.compile(
    r"^[a-z]:[/\\](?:windows|program files(?: \(x86\))?|programdata|"
    r"system volume information|\$recycle\.bin)(?:[/\\]|$)",
    re.IGNORECASE,
)

# Cloud-sync markers & conflict filename patterns
_CLOUD_SYNC_MARKERS = frozenset(
    {
        ".dropbox",
        ".dropbox.attr",
        ".owncloudsync.log",
        ".stfolder",
        ".gd",
    }
)
_CLOUD_SYNC_DIR_NAMES = frozenset(
    {
        "dropbox",
        "onedrive",
        "google drive",
        "icloud drive",
        "nextcloud",
        "owncloud",
    }
)
_CLOUD_CONFLICT_RE = re.compile(r"conflicted copy|conflict \d{4}-\d{2}-\d{2}", re.IGNORECASE)


def _validate_filename_component(name: str, *, allow_dot_manifest: bool = False) -> None:
    """Conservatively validate a single path component for POSIX, macOS, and Windows safety."""
    if not name:
        raise PathSafetyError("Filename must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise PathSafetyError(f"Filename contains control character: {name!r}")
    if "/" in name or "\\" in name:
        raise PathSafetyError(f"Filename must not contain path separators: {name!r}")
    if name in (".", ".."):
        raise PathSafetyError(f"Filename attempts directory traversal: {name!r}")
    if not allow_dot_manifest and name in (MANIFEST_FILENAME, MANIFEST_BACKUP_FILENAME):
        raise PathSafetyError(f"Filename collides with reserved vault manifest: {name!r}")
    if name == LOCK_FILENAME:
        raise PathSafetyError(f"Filename collides with reserved vault lock file: {name!r}")
    if is_temp_file(name):
        raise PathSafetyError(f"Filename collides with reserved temp file prefix: {name!r}")
    if ":" in name:
        raise PathSafetyError(f"Filename contains unsafe drive/stream colon syntax: {name!r}")
    if any(ch in _WINDOWS_FORBIDDEN_CHARS for ch in name):
        raise PathSafetyError(f"Filename contains cross-platform forbidden character: {name!r}")
    if name.endswith((".", " ")):
        raise PathSafetyError(
            f"Filename must not end with a trailing dot or space (Windows hazard): {name!r}"
        )
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_DEVICES:
        raise PathSafetyError(f"Filename uses Windows reserved device name {stem!r}: {name!r}")


def validate_safe_filename(name: str) -> str:
    """Validate that `name` is a safe single filename across POSIX, macOS, and Windows."""
    _validate_filename_component(name)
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
    for part in parts:
        if part == "..":
            raise PathSafetyError(f"Path attempts directory traversal: {rel_path!r}")
        _validate_filename_component(part, allow_dot_manifest=True)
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


def is_manifest_backup_file(filename: str) -> bool:
    """Return True if `filename` is the automatic backup vault manifest."""
    return filename == MANIFEST_BACKUP_FILENAME


def is_lock_file(filename: str) -> bool:
    """Return True if `filename` is the vault exclusive lock file."""
    return filename == LOCK_FILENAME


def open_no_follow(
    path: Path,
    mode: str = "rb",
    *,
    buffering: int = -1,
) -> BinaryIO:
    """Open `path` for binary I/O while refusing symlinks atomically (`O_NOFOLLOW` on POSIX)."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow:
        if mode == "rb":
            flags = os.O_RDONLY | o_nofollow
        elif mode == "r+b":
            flags = os.O_RDWR | o_nofollow
        elif mode == "a+b":
            flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | o_nofollow
        else:
            raise ValueError(f"Unsupported mode for open_no_follow: {mode!r}")
        try:
            fd = os.open(str(path), flags, 0o600)
        except OSError as exc:
            if exc.errno == getattr(errno, "ELOOP", None):
                raise PathSafetyError(f"Refusing to follow symlink on open: {path}") from exc
            raise
        try:
            return os.fdopen(fd, mode, buffering=buffering)  # type: ignore[return-value]
        except BaseException:
            os.close(fd)
            raise
    if path.is_symlink():
        raise PathSafetyError(f"Refusing to follow symlink on open: {path}")
    return path.open(mode, buffering=buffering)  # type: ignore[return-value]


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


def _platform_name() -> str:
    """Return `sys.platform` (helper avoids mypy unreachable-branch errors across OSes)."""
    return sys.platform


def _try_set_nocow(fd: int) -> bool:
    """Best-effort set Linux `FS_NOCOW_FL` on an empty file descriptor (Btrfs mitigation)."""
    if not _platform_name().startswith("linux"):
        return False
    try:
        import fcntl

        ioctl_fn = getattr(fcntl, "ioctl", None)
        if not callable(ioctl_fn):
            return False
        buf = struct.pack("I", 0)
        flags = struct.unpack("I", ioctl_fn(fd, _FS_IOC_GETFLAGS, buf))[0]
        if not (flags & _FS_NOCOW_FL):
            ioctl_fn(fd, _FS_IOC_SETFLAGS, struct.pack("I", flags | _FS_NOCOW_FL))
        return True
    except OSError:
        return False


def _full_fsync(fd: int) -> None:
    """Flush file data to storage, using macOS `F_FULLFSYNC` when available."""
    if _platform_name() == "darwin":
        try:
            import fcntl

            fcntl_fn = getattr(fcntl, "fcntl", None)
            f_fullfsync = getattr(fcntl, "F_FULLFSYNC", None)
            if callable(fcntl_fn) and isinstance(f_fullfsync, int):
                fcntl_fn(fd, f_fullfsync)
                return
        except OSError:
            pass
    os.fsync(fd)


def detect_cow_filesystem(path: Path) -> str | None:
    """Return the Copy-on-Write filesystem name (`btrfs`, `zfs`, `apfs`) if detected, else None."""
    plat = _platform_name()
    if plat == "darwin":
        return "apfs"
    if not plat.startswith("linux"):
        return None
    try:
        resolved = path.resolve()
        mountinfo = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    best_mount = ""
    best_fstype: str | None = None
    target_str = str(resolved)
    for line in mountinfo.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_parts = left.split()
        right_parts = right.split()
        if len(left_parts) < 5 or not right_parts:
            continue
        mount_point = left_parts[4].replace("\\040", " ")
        fstype = right_parts[0].lower()
        if (
            target_str == mount_point
            or target_str.startswith(mount_point.rstrip("/") + "/")
            or mount_point == "/"
        ) and len(mount_point) >= len(best_mount):
            best_mount = mount_point
            best_fstype = fstype
    if best_fstype in ("btrfs", "zfs", "bcachefs"):
        return best_fstype
    return None


def secure_unlink_file(path: Path, *, shred: bool = False, missing_ok: bool = False) -> None:
    """Unlink `path`, optionally overwriting with a NIST SP 800-88 single zero pass first.

    Note: In-place zero overwriting is effective on HDDs and non-CoW filesystems (ext4/NTFS),
    but cannot guarantee physical erasure on SSDs (FTL wear leveling) or CoW snapshots
    (Btrfs/ZFS/APFS), where Full Disk Encryption is required for physical confidentiality.
    """
    if not shred or path.is_symlink() or not path.is_file():
        unlink_file_safe(path, missing_ok=missing_ok)
        return

    if _is_windows():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)

    zero_block = bytes(_SHRED_CHUNK_SIZE)
    try:
        with open_no_follow(path, "r+b", buffering=0) as f_wipe:
            fd = f_wipe.fileno()
            remaining = os.fstat(fd).st_size
            f_wipe.seek(0)
            while remaining > 0:
                to_write = min(remaining, _SHRED_CHUNK_SIZE)
                f_wipe.write(zero_block if to_write == _SHRED_CHUNK_SIZE else zero_block[:to_write])
                remaining -= to_write
            _full_fsync(fd)
            f_wipe.truncate(0)
            _full_fsync(fd)
    except FileNotFoundError:
        if missing_ok:
            return
        raise
    unlink_file_safe(path, missing_ok=missing_ok)


@contextlib.contextmanager
def vault_lock(vault_root: Path) -> Iterator[Path]:
    """Acquire an exclusive non-blocking OS lock on `.privvault.lock` for concurrent safety."""
    lock_path = vault_root / LOCK_FILENAME
    if lock_path.is_symlink():
        raise PathSafetyError(f"Vault lock file must not be a symlink: {lock_path}")

    f_lock = open_no_follow(lock_path, "a+b")
    locked = False
    try:
        fd = f_lock.fileno()
        if sys.platform == "win32":
            import msvcrt

            try:
                f_lock.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError as exc:
                raise InvalidStateTransitionError(
                    f"Vault '{vault_root}' is currently locked by another privvault process."
                ) from exc
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError as exc:
                raise InvalidStateTransitionError(
                    f"Vault '{vault_root}' is currently locked by another privvault process."
                ) from exc
        yield lock_path
    finally:
        if locked:
            with contextlib.suppress(OSError):
                if sys.platform == "win32":
                    import msvcrt

                    f_lock.seek(0)
                    msvcrt.locking(f_lock.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(f_lock.fileno(), fcntl.LOCK_UN)
        f_lock.close()
        if locked:
            with contextlib.suppress(OSError):
                unlink_file_safe(lock_path, missing_ok=True)


def detect_cloud_sync_hazards(vault_root: Path) -> list[str]:
    """Detect cloud-sync directories or conflict files that risk mid-operation corruption."""
    hazards: list[str] = []
    resolved = vault_root.resolve()

    # Check vault and ancestors for cloud-sync metadata markers or known sync folder names.
    for ancestor in (resolved, *resolved.parents):
        if ancestor.name.lower() in _CLOUD_SYNC_DIR_NAMES:
            hazards.append(f"Vault is inside a cloud-synced directory ({ancestor.name!r}).")
            break
        for marker in _CLOUD_SYNC_MARKERS:
            if (ancestor / marker).exists():
                hazards.append(f"Cloud-sync marker {marker!r} detected in '{ancestor}'.")
                break
        if hazards:
            break

    # Check top-level and nested entries in vault_root for cloud conflict files.
    if resolved.is_dir():
        for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
            current = Path(dirpath)
            if len(current.relative_to(resolved).parts) > MAX_VAULT_DEPTH:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if not _is_symlink_or_junction(current / d)]
            for fname in filenames:
                if _CLOUD_CONFLICT_RE.search(fname):
                    hazards.append(f"Cloud-sync conflict file detected: {fname!r}.")
                    return hazards
    return hazards


def assert_safe_vault_target(vault_root: Path, *, force: bool = False) -> None:
    """Refuse to encrypt dangerous system roots, OS directories, or `$HOME` unless `force=True`."""
    if force:
        return
    resolved = vault_root.resolve()
    resolved_str = str(resolved)

    # 1. Any filesystem root (/, C:\, D:\, UNC root)
    if resolved == resolved.parent:
        raise PathSafetyError(
            f"Refusing to operate on filesystem root '{resolved}'. "
            "Pass --force if you really intend to target this directory."
        )

    # 2. User home directory ($HOME / C:\Users\<user>)
    with contextlib.suppress(RuntimeError, OSError):
        home = Path.home().resolve()
        if resolved == home:
            raise PathSafetyError(
                f"Refusing to operate on user home directory '{resolved}'. "
                "Target a specific subfolder or pass --force to override."
            )

    # 3. Platform system directories
    if _is_windows():
        if _WINDOWS_SUBTREE_BLOCKED_RE.match(resolved_str):
            raise PathSafetyError(
                f"Refusing to operate on Windows system directory '{resolved}'. "
                "Pass --force to override."
            )
        if len(resolved.parts) == 2 and resolved.parts[1].lower() in _WINDOWS_EXACT_BLOCKED:
            raise PathSafetyError(
                f"Refusing to operate on Windows system profile root '{resolved}'. "
                "Pass --force to override."
            )
    else:
        posix_str = resolved.as_posix()
        if posix_str in _POSIX_EXACT_BLOCKED or _POSIX_SUBTREE_BLOCKED_RE.match(posix_str):
            raise PathSafetyError(
                f"Refusing to operate on system directory '{resolved}'. Pass --force to override."
            )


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
    _try_set_nocow(tmp_fd)
    try:
        try:
            f_out = os.fdopen(tmp_fd, "wb")
        except BaseException:
            os.close(tmp_fd)
            raise
        with f_out:
            yield f_out
            f_out.flush()
            _full_fsync(f_out.fileno())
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
        rel_depth = len(current.relative_to(root_resolved).parts)
        if rel_depth > MAX_VAULT_DEPTH:
            raise PathSafetyError(
                f"Directory nesting depth {rel_depth} exceeds maximum allowed ({MAX_VAULT_DEPTH})."
            )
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
        rel_depth = len(current.relative_to(root_resolved).parts)
        if rel_depth > MAX_VAULT_DEPTH:
            raise PathSafetyError(
                f"Directory nesting depth {rel_depth} exceeds maximum allowed ({MAX_VAULT_DEPTH})."
            )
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
            if current == root_resolved and (
                is_manifest_file(fname) or is_manifest_backup_file(fname) or is_lock_file(fname)
            ):
                continue
            if is_temp_file(fname):
                if cleanup_temps and fpath.is_file():
                    unlink_file_safe(fpath, missing_ok=True)
                continue
            if fpath.is_file():
                yield fpath
