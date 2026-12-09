"""Unit tests for strict path safety validation and symlink escape rejection."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from privvault.errors import PathSafetyError
from privvault.path_safety import (
    MANIFEST_FILENAME,
    TEMP_FILE_PREFIX,
    assert_within_vault,
    cleanup_stale_temp_files,
    fsync_dir_safe,
    normalize_relative_path,
    replace_file_safe,
    unlink_file_safe,
    validate_safe_filename,
    validate_safe_relative_path,
    walk_vault_regular_files,
)


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        ".",
        "..",
        "a/b.txt",
        "a\\b.txt",
        "bad\x00name.txt",
        MANIFEST_FILENAME,
        "C:evil.txt",
        "file.txt:stream",
    ],
)
def test_validate_safe_filename_rejects_unsafe(bad_name: str) -> None:
    with pytest.raises(PathSafetyError):
        validate_safe_filename(bad_name)


def test_validate_safe_filename_accepts_normal_names() -> None:
    assert validate_safe_filename("document.pdf") == "document.pdf"
    assert validate_safe_filename("résumé 2026 (final).docx") == "résumé 2026 (final).docx"


@pytest.mark.parametrize(
    "bad_rel",
    [
        "",
        ".",
        "..",
        "../outside.txt",
        "a/../../outside.txt",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\secret.txt",
        "C:relative.txt",
        "sub/bad\x00file.txt",
    ],
)
def test_validate_safe_relative_path_rejects_traversal(tmp_path: Path, bad_rel: str) -> None:
    with pytest.raises(PathSafetyError):
        validate_safe_relative_path(bad_rel, tmp_path)


def test_validate_safe_relative_path_accepts_nested(tmp_path: Path) -> None:
    resolved = validate_safe_relative_path("a/b/c.txt", tmp_path)
    assert resolved == (tmp_path / "a" / "b" / "c.txt").resolve()


def test_walk_skips_manifest_and_temp_files(tmp_path: Path) -> None:
    (tmp_path / MANIFEST_FILENAME).write_text("{}", encoding="utf-8")
    (tmp_path / f"{TEMP_FILE_PREFIX}12345").write_bytes(b"temp")
    (tmp_path / "real.txt").write_text("hello", encoding="utf-8")

    found = list(walk_vault_regular_files(tmp_path))
    assert [p.name for p in found] == ["real.txt"]


def test_walk_rejects_symlink_escape(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("sensitive", encoding="utf-8")

    link_path = vault_dir / "escape_link.txt"
    try:
        os.symlink(outside, link_path)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host.")

    with pytest.raises(PathSafetyError, match="symlink escape"):
        list(walk_vault_regular_files(vault_dir))


def test_path_safety_additional_edge_cases(tmp_path: Path) -> None:
    # Nested colon / ADS syntax
    with pytest.raises(PathSafetyError, match="colon"):
        validate_safe_relative_path("subdir/file.txt:stream", tmp_path)

    # assert_within_vault accepts inner path and rejects outer path
    inner = tmp_path / "vault" / "inside.txt"
    inner.parent.mkdir()
    inner.write_text("ok", encoding="utf-8")
    assert assert_within_vault(inner, inner.parent) == inner.resolve()

    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    with pytest.raises(PathSafetyError, match="escapes vault root"):
        assert_within_vault(outside, inner.parent)

    # walk_vault_regular_files and cleanup_stale_temp_files reject non-directory
    with pytest.raises(NotADirectoryError):
        list(walk_vault_regular_files(inner))
    with pytest.raises(NotADirectoryError):
        cleanup_stale_temp_files(inner)


def test_cleanup_stale_temp_files_and_readonly_helpers(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    nested = vault / "a" / "b"
    nested.mkdir(parents=True)

    keep_file = nested / "keep.txt"
    keep_file.write_text("important", encoding="utf-8")
    manifest = vault / MANIFEST_FILENAME
    manifest.write_text("{}", encoding="utf-8")

    tmp1 = vault / f"{TEMP_FILE_PREFIX}root_leftover"
    tmp2 = nested / f"{TEMP_FILE_PREFIX}nested_readonly"
    tmp1.write_bytes(b"partial1")
    tmp2.write_bytes(b"partial2")
    os.chmod(tmp2, stat.S_IREAD)

    removed = cleanup_stale_temp_files(vault)
    assert removed == 2
    assert not tmp1.exists()
    assert not tmp2.exists()
    assert keep_file.read_text(encoding="utf-8") == "important"
    assert manifest.is_file()

    # replace_file_safe & unlink_file_safe with read-only target
    dst = vault / "target.txt"
    dst.write_text("old", encoding="utf-8")
    os.chmod(dst, stat.S_IREAD)
    src = vault / "new.txt"
    src.write_text("new", encoding="utf-8")
    replace_file_safe(src, dst)
    assert dst.read_text(encoding="utf-8") == "new"
    assert not src.exists()

    os.chmod(dst, stat.S_IREAD)
    unlink_file_safe(dst)
    assert not dst.exists()


def test_normalize_relative_path_cross_platform_and_fsync_dir_safe(tmp_path: Path) -> None:
    assert normalize_relative_path("a\\b\\c.txt") == "a/b/c.txt"
    assert normalize_relative_path("./nested//dir\\résumé 日本語.pdf") == (
        "nested/dir/résumé 日本語.pdf"
    )
    assert normalize_relative_path("single.txt") == "single.txt"

    for bad in ("", ".", "..", "a\\..\\b.txt", "/abs/path", "\\win\\abs", "D:\\secret.txt"):
        with pytest.raises(PathSafetyError):
            normalize_relative_path(bad)

    # Should be a safe no-op on Windows and best-effort fsync on POSIX
    fsync_dir_safe(tmp_path)


def test_open_no_follow_fallback_and_fd_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from privvault import path_safety

    target = tmp_path / "data.bin"
    target.write_bytes(b"hello")

    # Non-ELOOP OSError is propagated
    with pytest.raises(FileNotFoundError):
        path_safety.open_no_follow(tmp_path / "missing.bin", "rb")

    # Failure in os.fdopen closes raw fd cleanly
    closed_fds: list[int] = []
    real_close = os.close

    def _spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    if getattr(os, "O_NOFOLLOW", 0):

        def _boom(*_a: object, **_kw: object) -> object:
            raise RuntimeError("boom")

        monkeypatch.setattr(os, "fdopen", _boom)
        monkeypatch.setattr(os, "close", _spy_close)
        with pytest.raises(RuntimeError, match="boom"):
            path_safety.open_no_follow(target, "rb")
        assert len(closed_fds) == 1

    # Windows-style fallback when O_NOFOLLOW == 0
    monkeypatch.undo()
    monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
    with path_safety.open_no_follow(target, "rb") as f:
        assert f.read() == b"hello"
    monkeypatch.setattr(Path, "is_symlink", lambda _self: True)
    with pytest.raises(PathSafetyError):
        path_safety.open_no_follow(target, "rb")


def test_place_file_no_overwrite_race_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from privvault import path_safety

    src = tmp_path / "src.tmp"
    dst = tmp_path / "dst.bin"
    src.write_bytes(b"payload")

    # Simulated concurrent FileExistsError from os.link
    monkeypatch.setattr(os, "link", lambda _s, _d: (_ for _ in ()).throw(FileExistsError("race")))
    with pytest.raises(FileExistsError):
        path_safety.place_file_no_overwrite(src, dst)

    # Simulated FAT32/exFAT OSError when destination appeared concurrently
    def _link_oserror_create(_s: Path, d: Path) -> None:
        d.write_bytes(b"other")
        raise OSError("operation not supported")

    monkeypatch.setattr(os, "link", _link_oserror_create)
    with pytest.raises(FileExistsError):
        path_safety.place_file_no_overwrite(src, dst)
    dst.unlink()

    # Simulated FAT32/exFAT OSError fallback succeeds when dst is absent
    monkeypatch.setattr(os, "link", lambda _s, _d: (_ for _ in ()).throw(OSError("unsupported")))
    path_safety.place_file_no_overwrite(src, dst)
    assert dst.read_bytes() == b"payload"
    assert not src.exists()


def test_nocow_and_full_fsync_platform_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import struct
    import sys
    import types

    from privvault import path_safety

    # Non-Linux _try_set_nocow returns False
    monkeypatch.setattr(path_safety, "_platform_name", lambda: "win32")
    assert path_safety._try_set_nocow(0) is False

    # Linux _try_set_nocow sets FS_NOCOW_FL when ioctl succeeds
    monkeypatch.setattr(path_safety, "_platform_name", lambda: "linux")
    calls: list[tuple[int, int]] = []
    fake_fcntl = types.ModuleType("fcntl")

    def _fake_ioctl(fd: int, req: int, arg: bytes) -> bytes:
        calls.append((fd, req))
        if req == path_safety._FS_IOC_GETFLAGS:
            return struct.pack("I", 0)
        return arg

    fake_fcntl.ioctl = _fake_ioctl  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)
    assert path_safety._try_set_nocow(7) is True
    assert len(calls) == 2

    # Linux _try_set_nocow returns False when ioctl is absent
    empty_fcntl = types.ModuleType("fcntl")
    monkeypatch.setitem(sys.modules, "fcntl", empty_fcntl)
    assert path_safety._try_set_nocow(7) is False

    # Darwin _full_fsync uses F_FULLFSYNC and falls back to os.fsync on OSError
    monkeypatch.setattr(path_safety, "_platform_name", lambda: "darwin")
    fsync_calls: list[int] = []
    fcntl_calls: list[tuple[int, int]] = []
    darwin_fcntl = types.ModuleType("fcntl")
    darwin_fcntl.F_FULLFSYNC = 51  # type: ignore[attr-defined]
    darwin_fcntl.fcntl = lambda fd, cmd: fcntl_calls.append((fd, cmd))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fcntl", darwin_fcntl)
    monkeypatch.setattr(os, "fsync", lambda fd: fsync_calls.append(fd))
    path_safety._full_fsync(9)
    assert fcntl_calls == [(9, 51)]
    assert fsync_calls == []

    def _fail_fcntl(_fd: int, _cmd: int) -> None:
        raise OSError("not supported")

    darwin_fcntl.fcntl = _fail_fcntl  # type: ignore[attr-defined]
    path_safety._full_fsync(9)
    assert fsync_calls == [9]


def test_detect_cow_filesystem_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from privvault import path_safety

    monkeypatch.setattr(path_safety, "_platform_name", lambda: "win32")
    assert path_safety.detect_cow_filesystem(tmp_path) is None

    monkeypatch.setattr(path_safety, "_platform_name", lambda: "linux")
    resolved_escaped = str(tmp_path.resolve()).replace(" ", r"\040")
    fake_mountinfo = "\n".join(
        [
            "malformed line without separator",
            "1 2 3 - ext4 /dev/sda1",
            "20 1 0:1 / / rw - ext4 /dev/sda1 rw",
            f"21 20 0:2 / {resolved_escaped} rw - btrfs /dev/sdb1 rw",
        ]
    )
    real_read_text = Path.read_text

    def _mock_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self == Path("/proc/self/mountinfo"):
            return fake_mountinfo
        return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _mock_read_text)
    assert path_safety.detect_cow_filesystem(tmp_path) == "btrfs"

    # Non-CoW mount returns None
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda self, *a, **kw: (
            "20 1 0:1 / / rw - ext4 /dev/sda1 rw\n"
            if self == Path("/proc/self/mountinfo")
            else real_read_text(self, *a, **kw)
        ),
    )
    assert path_safety.detect_cow_filesystem(tmp_path) is None

    # OSError reading mountinfo returns None
    def _fail_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self == Path("/proc/self/mountinfo"):
            raise OSError("proc unavailable")
        return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _fail_read_text)
    assert path_safety.detect_cow_filesystem(tmp_path) is None


def test_secure_unlink_vault_lock_cloud_markers_and_atomic_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from privvault import path_safety

    # secure_unlink_file: FileNotFoundError during open_no_follow with missing_ok True/False
    victim = tmp_path / "victim.bin"
    victim.write_bytes(b"secret")
    monkeypatch.setattr(
        path_safety, "open_no_follow", lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError())
    )
    path_safety.secure_unlink_file(victim, shred=True, missing_ok=True)
    with pytest.raises(FileNotFoundError):
        path_safety.secure_unlink_file(victim, shred=True, missing_ok=False)
    monkeypatch.undo()

    # secure_unlink_file Windows chmod branch
    monkeypatch.setattr(path_safety, "_is_windows", lambda: True)
    path_safety.secure_unlink_file(victim, shred=True)
    assert not victim.exists()
    monkeypatch.undo()

    # vault_lock rejects symlink lock file
    lock_file = tmp_path / path_safety.LOCK_FILENAME
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == lock_file)
    with pytest.raises(PathSafetyError), path_safety.vault_lock(tmp_path):
        pass
    monkeypatch.undo()

    # detect_cloud_sync_hazards detects cloud marker file
    cloud_dir = tmp_path / "sync_workspace"
    cloud_dir.mkdir()
    (cloud_dir / ".stfolder").write_text("", encoding="utf-8")
    hazards = path_safety.detect_cloud_sync_hazards(cloud_dir)
    assert any(".stfolder" in h for h in hazards)

    # detect_cloud_sync_hazards stops cleanly beyond MAX_VAULT_DEPTH
    deep_dir = tmp_path / "deep_cloud"
    nested = deep_dir / "a" / "b"
    nested.mkdir(parents=True)
    monkeypatch.setattr(path_safety, "MAX_VAULT_DEPTH", 1)
    assert path_safety.detect_cloud_sync_hazards(deep_dir) == []

    # cleanup_stale_temp_files raises PathSafetyError beyond MAX_VAULT_DEPTH
    with pytest.raises(PathSafetyError):
        path_safety.cleanup_stale_temp_files(deep_dir)
    monkeypatch.undo()

    # fsync_dir_safe is a no-op on Windows
    monkeypatch.setattr(os, "name", "nt")
    path_safety.fsync_dir_safe(tmp_path)
    monkeypatch.undo()

    # atomic_target cleans up fd and temp file if os.fdopen raises
    target = tmp_path / "atomic.bin"
    monkeypatch.setattr(os, "fdopen", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("fd")))
    with pytest.raises(RuntimeError, match="fd"), path_safety.atomic_target(target):
        pass
    assert not target.exists()
    assert list(tmp_path.glob(f"{path_safety.TEMP_FILE_PREFIX}*")) == []
