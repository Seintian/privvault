"""End-to-end CLI tests covering encrypt, status, verify, passwd, recover, and decrypt."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from privvault.cli import main
from privvault.manifest import manifest_path
from privvault.path_safety import ENCRYPTED_SUFFIX, walk_vault_regular_files


def _extract_recovery_key(sheet_text: str) -> str:
    match = re.search(r"([A-Z2-7]{4}(?:-[A-Z2-7]{4}){13})", sheet_text)
    assert match is not None, f"Could not find recovery key in sheet:\n{sheet_text}"
    return match.group(1)


def test_cli_full_inplace_lifecycle(
    sample_tree: tuple[Path, dict[str, bytes]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root, expected = sample_tree
    recovery_sheet = tmp_path / "offline_recovery.txt"

    # 1. status on uninitialized directory
    assert main(["status", str(root)]) == 0
    out = capsys.readouterr().out
    assert "uninitialized" in out
    assert f"Plaintext Files : {len(expected)}" in out

    # 2. encrypt in-place with --recovery-out
    assert (
        main(
            [
                "encrypt",
                str(root),
                "--password",
                "InitialPass!42",
                "--recovery-out",
                str(recovery_sheet),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert recovery_sheet.is_file()
    recovery_key = _extract_recovery_key(recovery_sheet.read_text(encoding="utf-8"))

    # 3. status on locked vault
    assert main(["status", str(root)]) == 0
    out = capsys.readouterr().out
    assert "State           : locked" in out
    assert "Naming Strategy : obfuscated" in out
    assert f"Encrypted Files : {len(expected)}" in out
    assert "Plaintext Files : 0" in out

    # 4. illegal transition: encrypt already-locked vault must fail with exit code 1
    assert main(["encrypt", str(root), "--password", "InitialPass!42"]) == 1
    err = capsys.readouterr().err
    assert "already locked" in err.lower()

    # 5. verify with password
    assert main(["verify", str(root), "--password", "InitialPass!42"]) == 0
    out = capsys.readouterr().out
    assert "OK:" in out

    # 6. verify with wrong password fails
    assert main(["verify", str(root), "--password", "WrongPass"]) == 1
    capsys.readouterr()

    # 7. passwd rotation in-place
    assert (
        main(
            [
                "passwd",
                str(root),
                "--password",
                "InitialPass!42",
                "--new-password",
                "RotatedPass!99",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Old password fails, new password succeeds
    assert main(["verify", str(root), "--password", "InitialPass!42"]) == 1
    capsys.readouterr()
    assert main(["verify", str(root), "--password", "RotatedPass!99"]) == 0
    capsys.readouterr()

    # 8. decrypt in-place
    assert main(["decrypt", str(root), "--password", "RotatedPass!99"]) == 0
    capsys.readouterr()

    assert main(["status", str(root)]) == 0
    out = capsys.readouterr().out
    assert "State           : unlocked" in out
    assert f"Plaintext Files : {len(expected)}" in out

    # Verify decrypted contents match byte-for-byte
    for rel, content in expected.items():
        assert (root / rel).read_bytes() == content

    # Illegal transition: decrypt already-unlocked vault fails
    assert main(["decrypt", str(root), "--password", "RotatedPass!99"]) == 1
    capsys.readouterr()

    # 9. re-lock unlocked vault with `encrypt`
    assert main(["encrypt", str(root), "--password", "RotatedPass!99", "--sequential"]) == 0
    capsys.readouterr()
    assert all(f.name.endswith(ENCRYPTED_SUFFIX) for f in walk_vault_regular_files(root))

    # 10. recover: reset-password via recovery key
    assert (
        main(
            [
                "recover",
                str(root),
                "--action",
                "reset-password",
                "--recovery-key",
                recovery_key,
                "--new-password",
                "RecoveredPass!77",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["verify", str(root), "--password", "RecoveredPass!77"]) == 0
    capsys.readouterr()

    # 11. recover: decrypt with --remove-meta
    assert (
        main(
            [
                "recover",
                str(root),
                "--action",
                "decrypt",
                "--recovery-key",
                recovery_key,
                "--remove-meta",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert not manifest_path(root).exists()
    assert main(["status", str(root)]) == 0
    out = capsys.readouterr().out
    assert "State           : uninitialized" in out


def test_cli_keep_names_and_corrupted_status(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "keep_vault"
    folder.mkdir()
    (folder / "notes.txt").write_text("top secret notes", encoding="utf-8")

    assert main(["encrypt", str(folder), "--keep-names", "--password", "pw123"]) == 0
    capsys.readouterr()
    assert (folder / "notes.txt.pvf").is_file()
    assert not (folder / "notes.txt").exists()

    assert main(["status", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "Naming Strategy : suffix" in out

    # Corrupt manifest -> status returns exit code 2
    manifest_path(folder).write_text("not-valid-json", encoding="utf-8")
    assert main(["status", str(folder)]) == 2
    out = capsys.readouterr().out
    assert "INVALID" in out
