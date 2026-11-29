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
