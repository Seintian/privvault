"""Unit tests for strict path safety validation and symlink escape rejection."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from privvault.errors import PathSafetyError
from privvault.path_safety import (
    MANIFEST_FILENAME,
    TEMP_FILE_PREFIX,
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
