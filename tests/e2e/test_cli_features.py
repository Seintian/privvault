"""End-to-end CLI tests for rotate-recovery, stdin credentials, status --json, and guards."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

from privvault.cli import main
from privvault.manifest import manifest_path


def _extract_recovery_key(text: str) -> str:
    match = re.search(r"([A-Z2-7]{4}(?:-[A-Z2-7]{4}){13})", text)
    assert match is not None, f"Could not find recovery key in:\n{text}"
    return match.group(1)


def test_cli_recovery_out_inside_vault_refused_and_0600_outside(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "a.txt").write_text("secret", encoding="utf-8")

    # Refuses writing recovery sheet inside vault
    inside = vault / "recovery.txt"
    assert main(["encrypt", str(vault), "--password", "Pass!1", "--recovery-out", str(inside)]) == 1
    err = capsys.readouterr().err
    assert "Refusing to write recovery sheet inside the vault" in err
    assert not manifest_path(vault).exists()
    assert not inside.exists()

    # Succeeds writing outside vault with 0600 permissions on POSIX
    outside = tmp_path / "safe_recovery.txt"
    assert (
        main(["encrypt", str(vault), "--password", "Pass!1", "--recovery-out", str(outside)]) == 0
    )
    assert outside.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(outside.stat().st_mode) == 0o600


def test_cli_rotate_recovery_and_relock_warnings(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "doc.txt").write_text("hello", encoding="utf-8")

    # Uninitialized rotate-recovery fails
    assert main(["rotate-recovery", str(vault), "--password", "Pass!1"]) == 1

    sheet1 = tmp_path / "sheet1.txt"
    assert main(["encrypt", str(vault), "--password", "Pass!1", "--recovery-out", str(sheet1)]) == 0
    rec1 = _extract_recovery_key(sheet1.read_text(encoding="utf-8"))

    # rotate-recovery refuses in-vault --recovery-out
    assert (
        main(
            [
                "rotate-recovery",
                str(vault),
                "--password",
                "Pass!1",
                "--recovery-out",
                str(vault / "bad.txt"),
            ]
        )
        == 1
    )

    # Rotate recovery key using password and write new sheet
    sheet2 = tmp_path / "sheet2.txt"
    assert (
        main(
            [
                "rotate-recovery",
                str(vault),
                "--password",
                "Pass!1",
                "--recovery-out",
                str(sheet2),
            ]
        )
        == 0
    )
    rec2 = _extract_recovery_key(sheet2.read_text(encoding="utf-8"))
    assert rec2 != rec1

    # Old recovery key fails; new recovery key works
    assert main(["verify", str(vault), "--use-recovery", "--recovery-key", rec1]) == 1
    assert main(["verify", str(vault), "--use-recovery", "--recovery-key", rec2]) == 0

    # Decrypt, then re-lock with ignored flags -> emits warnings to stderr
    assert main(["decrypt", str(vault), "--password", "Pass!1"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "encrypt",
                str(vault),
                "--password",
                "Pass!1",
                "--keep-names",
                "--recovery-out",
                str(tmp_path / "unused.txt"),
            ]
        )
        == 0
    )
    err = capsys.readouterr().err
    assert "Warning: --keep-names is ignored" in err
    assert "Warning: --recovery-out is ignored" in err


def test_cli_stdin_credentials_status_json_and_quiet(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "stdin_vault"
    vault.mkdir()
    (vault / "file.txt").write_text("content", encoding="utf-8")

    # status --json on uninitialized
    assert main(["status", str(vault), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["state"] == "uninitialized"
    assert data["plaintext_files"] == 1
    assert data["manifest_valid"] is True

    # Empty stdin fails cleanly
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert main(["encrypt", str(vault), "--password-stdin"]) == 1

    # Encrypt with --password-stdin and --quiet
    monkeypatch.setattr("sys.stdin", io.StringIO("StdinPass!9\n"))
    assert main(["encrypt", str(vault), "--password-stdin", "--quiet"]) == 0
    out = capsys.readouterr().out.strip()
    rec_key = _extract_recovery_key(out)
    assert "Locked vault" not in out

    # status --json on locked
    assert main(["status", str(vault), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["state"] == "locked"
    assert data["encrypted_files"] == 1

    # Verify via --recovery-key-stdin
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{rec_key}\n"))
    assert main(["verify", str(vault), "--recovery-key-stdin", "--quiet"]) == 0
    assert capsys.readouterr().out == ""

    # Decrypt via --password-stdin
    monkeypatch.setattr("sys.stdin", io.StringIO("StdinPass!9\n"))
    assert main(["decrypt", str(vault), "--password-stdin", "--quiet"]) == 0

    # status --json on corrupted manifest returns exit code 2 with valid JSON
    manifest_path(vault).write_text("{corrupt", encoding="utf-8")
    assert main(["status", str(vault), "--json"]) == 2
    bad = json.loads(capsys.readouterr().out)
    assert bad["manifest_valid"] is False
    assert bad["manifest_error"] is not None


def test_cli_passwd_authenticates_before_prompting_and_tty_progress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "ux_vault"
    vault.mkdir()
    (vault / "f1.txt").write_text("one", encoding="utf-8")
    assert main(["encrypt", str(vault), "--password", "Correct!1"]) == 0

    # Wrong current password fails BEFORE prompting for new password
    prompted = {"called": False}

    def _should_not_prompt(_prompt: str = "") -> str:
        prompted["called"] = True
        return "NewPass!2"

    monkeypatch.setattr("getpass.getpass", _should_not_prompt)
    assert main(["passwd", str(vault), "--password", "Wrong!1"]) == 1
    assert prompted["called"] is False

    # TTY progress output writes to stderr
    class _FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    fake_err = _FakeTty()
    monkeypatch.setattr("sys.stderr", fake_err)
    assert main(["verify", str(vault), "--password", "Correct!1"]) == 0
    assert "Verifying: 1/1 files" in fake_err.getvalue()


def test_cli_recover_unlocked_interactive_and_stdin_and_format_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from privvault.cli import _format_bytes

    assert _format_bytes(0) == "0 B"
    assert _format_bytes(2 * 1024**4) == "2.0 TiB"

    vault = tmp_path / "rec_unlocked"
    vault.mkdir()
    (vault / "f.txt").write_text("data", encoding="utf-8")
    sheet = tmp_path / "rec.txt"
    assert main(["encrypt", str(vault), "--password", "Init!1", "--recovery-out", str(sheet)]) == 0
    rec_key = _extract_recovery_key(sheet.read_text(encoding="utf-8"))

    # Decrypt to unlocked state
    assert main(["decrypt", str(vault), "--password", "Init!1"]) == 0

    # Interactive recover on UnlockedVault rejects invalid choice "1"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{rec_key}\n"))
    monkeypatch.setattr("builtins.input", lambda _p="": "1")
    assert main(["recover", str(vault), "--recovery-key-stdin"]) == 1

    # Interactive recover on UnlockedVault accepts "2" (reset-password)
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{rec_key}\n"))
    monkeypatch.setattr("builtins.input", lambda _p="": "2")
    assert main(["recover", str(vault), "--recovery-key-stdin", "--new-password", "Reset!2"]) == 0

    # New password works for re-locking
    assert main(["encrypt", str(vault), "--password", "Reset!2"]) == 0

    # rotate-recovery using --use-recovery and --recovery-key-stdin
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{rec_key}\n"))
    assert main(["rotate-recovery", str(vault), "--use-recovery", "--recovery-key-stdin"]) == 0
    new_rec = _extract_recovery_key(capsys.readouterr().out)
    assert new_rec != rec_key

    # Conflicting credential flags rejected cleanly with exit code 1
    assert main(["verify", str(vault), "--password", "Reset!2", "--password-stdin"]) == 1
    assert main(["verify", str(vault), "--recovery-key", new_rec, "--recovery-key-stdin"]) == 1
    assert main(["verify", str(vault), "--password", "Reset!2", "--use-recovery"]) == 1
    assert main(["recover", str(vault), "--recovery-key", new_rec, "--recovery-key-stdin"]) == 1

    # --recovery-out pointing to an existing directory is rejected BEFORE encrypting
    fresh = tmp_path / "fresh_dir"
    fresh.mkdir()
    (fresh / "x.txt").write_text("x", encoding="utf-8")
    out_dir = tmp_path / "existing_dir"
    out_dir.mkdir()
    assert (
        main(["encrypt", str(fresh), "--password", "Pass!1", "--recovery-out", str(out_dir)]) == 1
    )
    assert not manifest_path(fresh).exists()
    assert main(["encrypt", str(fresh), "--password", "Pass!1", "--password-stdin"]) == 1


def test_cli_new_password_stdin_passwd_and_recover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = tmp_path / "stdin_new_pw_vault"
    vault.mkdir()
    (vault / "doc.txt").write_text("confidential", encoding="utf-8")
    rec_sheet = tmp_path / "rec.txt"

    assert (
        main(
            [
                "encrypt",
                str(vault),
                "--password",
                "OldPass!1",
                "--recovery-out",
                str(rec_sheet),
                "-q",
            ]
        )
        == 0
    )

    rec_key = _extract_recovery_key(rec_sheet.read_text(encoding="utf-8"))

    # Conflict check on passwd & recover
    assert (
        main(
            [
                "passwd",
                str(vault),
                "--password",
                "OldPass!1",
                "--new-password",
                "NewPass!2",
                "--new-password-stdin",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "recover",
                str(vault),
                "--action",
                "reset-password",
                "--recovery-key",
                rec_key,
                "--new-password",
                "NewPass!2",
                "--new-password-stdin",
            ]
        )
        == 1
    )

    # passwd with two-line stdin (--password-stdin + --new-password-stdin)
    monkeypatch.setattr(sys, "stdin", io.StringIO("OldPass!1\nNewPass!2\n"))
    assert main(["passwd", str(vault), "--password-stdin", "--new-password-stdin", "-q"]) == 0
    assert main(["verify", str(vault), "--password", "NewPass!2", "-q"]) == 0

    # passwd with missing second line fails cleanly (never sets empty password)
    monkeypatch.setattr(sys, "stdin", io.StringIO("NewPass!2\n"))
    assert main(["passwd", str(vault), "--password-stdin", "--new-password-stdin", "-q"]) == 1

    # recover reset-password with two-line stdin (--recovery-key-stdin + --new-password-stdin)
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{rec_key}\nResetPass!3\n"))
    assert (
        main(
            [
                "recover",
                str(vault),
                "--action",
                "reset-password",
                "--recovery-key-stdin",
                "--new-password-stdin",
                "-q",
            ]
        )
        == 0
    )
    assert main(["decrypt", str(vault), "--password", "ResetPass!3", "-q"]) == 0
    assert (vault / "doc.txt").read_text(encoding="utf-8") == "confidential"
