"""End-to-end CLI tests covering encrypt, status, verify, passwd, recover, and decrypt."""

from __future__ import annotations

import errno
import re
from pathlib import Path

import pytest

from privvault.cli import EXIT_INTERNAL_ERROR, EXIT_IO_ERROR, _format_duration, main
from privvault.manifest import manifest_path
from privvault.path_safety import ENCRYPTED_SUFFIX, TEMP_FILE_PREFIX, walk_vault_regular_files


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
    enc_out = capsys.readouterr().out
    assert "encrypted=" in enc_out
    assert "data=" in enc_out
    assert "elapsed=" in enc_out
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
    assert "elapsed=" in out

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
    dec_out = capsys.readouterr().out
    assert "decrypted=" in dec_out
    assert "data=" in dec_out
    assert "elapsed=" in dec_out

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


def test_cli_error_exit_codes_and_invalid_transitions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing_dir"
    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("hello", encoding="utf-8")

    # Missing dir & non-dir across all subcommands -> exit code 1
    for cmd in (
        ["status", str(missing)],
        ["status", str(regular_file)],
        ["encrypt", str(missing), "--password", "pw"],
        ["decrypt", str(missing), "--password", "pw"],
        ["verify", str(missing), "--password", "pw"],
        ["passwd", str(missing), "--password", "pw", "--new-password", "pw2"],
        ["recover", str(missing), "--recovery-key", "AAAA"],
    ):
        assert main(cmd) == 1
        assert "Error:" in capsys.readouterr().err

    # Uninitialized dir invalid transitions
    vault = tmp_path / "uninit_vault"
    vault.mkdir()
    (vault / "a.txt").write_text("alpha", encoding="utf-8")

    assert main(["encrypt", str(vault), "--password", ""]) == 1
    assert "empty" in capsys.readouterr().err.lower()

    for cmd in (
        ["decrypt", str(vault), "--password", "pw"],
        ["verify", str(vault), "--password", "pw"],
        ["passwd", str(vault), "--password", "pw", "--new-password", "pw2"],
        ["recover", str(vault), "--action", "decrypt", "--recovery-key", "AAAA"],
    ):
        assert main(cmd) == 1
        assert "Error:" in capsys.readouterr().err

    # Encrypt vault, then test wrong password, bad recovery key, and wrong-vault recovery key
    sheet = tmp_path / "rec.txt"
    assert (
        main(["encrypt", str(vault), "--password", "GoodPass!1", "--recovery-out", str(sheet)]) == 0
    )
    capsys.readouterr()
    rec_key = _extract_recovery_key(sheet.read_text(encoding="utf-8"))

    from privvault.recovery import generate_recovery_key

    other_raw, other_rec_key = generate_recovery_key()
    with other_raw:
        # Wrong password
        assert main(["decrypt", str(vault), "--password", "WrongPass"]) == 1
        capsys.readouterr()
        assert (
            main(["passwd", str(vault), "--password", "WrongPass", "--new-password", "New1"]) == 1
        )
        capsys.readouterr()

        # Invalid checksum recovery key
        assert main(["verify", str(vault), "--use-recovery", "--recovery-key", "BAD-KEY"]) == 1
        capsys.readouterr()

        # Valid checksum, wrong vault recovery key
        assert main(["verify", str(vault), "--use-recovery", "--recovery-key", other_rec_key]) == 1
        capsys.readouterr()

    # Verify using --use-recovery with real key succeeds
    assert main(["verify", str(vault), "--use-recovery", "--recovery-key", rec_key]) == 0
    assert "OK:" in capsys.readouterr().out

    # Decrypt to unlocked state
    assert main(["decrypt", str(vault), "--password", "GoodPass!1"]) == 0
    capsys.readouterr()

    # Invalid transitions on unlocked vault: verify, decrypt, recover --action decrypt
    assert main(["verify", str(vault), "--password", "GoodPass!1"]) == 1
    capsys.readouterr()
    assert main(["decrypt", str(vault), "--password", "GoodPass!1"]) == 1
    capsys.readouterr()
    assert main(["recover", str(vault), "--action", "decrypt", "--recovery-key", rec_key]) == 1
    capsys.readouterr()

    # passwd on unlocked vault succeeds
    assert (
        main(
            [
                "passwd",
                str(vault),
                "--password",
                "GoodPass!1",
                "--new-password",
                "UnlockedNewPass!2",
            ]
        )
        == 0
    )
    assert "state=unlocked" in capsys.readouterr().out


def test_cli_env_vars_interactive_prompts_and_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "interactive_vault"
    vault.mkdir()
    (vault / "note.txt").write_text("secret note", encoding="utf-8")
    sheet = tmp_path / "rec_sheet.txt"

    # 1. Interactive getpass: mismatched passwords -> exit 1
    pw_iter = iter(["PassA!1", "PassB!2"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(pw_iter))
    monkeypatch.delenv("PRIVVAULT_PASSWORD", raising=False)
    assert main(["encrypt", str(vault)]) == 1
    assert "do not match" in capsys.readouterr().err.lower()

    # 2. Interactive getpass: empty password -> exit 1
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": "")
    assert main(["encrypt", str(vault)]) == 1
    assert "empty" in capsys.readouterr().err.lower()

    # 3. Interactive getpass: matching passwords -> succeeds
    pw_iter2 = iter(["InteractivePass!1", "InteractivePass!1"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(pw_iter2))
    assert main(["encrypt", str(vault), "--recovery-out", str(sheet)]) == 0
    capsys.readouterr()
    rec_key = _extract_recovery_key(sheet.read_text(encoding="utf-8"))

    # 4. Environment variable flows (PRIVVAULT_PASSWORD & PRIVVAULT_RECOVERY_KEY)
    monkeypatch.setenv("PRIVVAULT_PASSWORD", "InteractivePass!1")
    assert main(["verify", str(vault)]) == 0
    capsys.readouterr()
    monkeypatch.delenv("PRIVVAULT_PASSWORD")

    monkeypatch.setenv("PRIVVAULT_RECOVERY_KEY", rec_key)
    assert main(["verify", str(vault), "--use-recovery"]) == 0
    capsys.readouterr()

    # 5. Interactive `recover` choices: invalid -> exit 1, "2" (reset-password), "1" (decrypt)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "9")
    assert main(["recover", str(vault)]) == 1
    assert "invalid choice" in capsys.readouterr().err.lower()

    monkeypatch.setattr("builtins.input", lambda _prompt="": "2")
    monkeypatch.setenv("PRIVVAULT_NEW_PASSWORD", "ResetViaInteractive!3")
    assert main(["recover", str(vault)]) == 0
    capsys.readouterr()
    monkeypatch.delenv("PRIVVAULT_NEW_PASSWORD")

    monkeypatch.setattr("builtins.input", lambda _prompt="": "1")
    assert main(["recover", str(vault), "--remove-meta"]) == 0
    capsys.readouterr()
    assert not manifest_path(vault).exists()
    assert (vault / "note.txt").read_text(encoding="utf-8") == "secret note"
    monkeypatch.delenv("PRIVVAULT_RECOVERY_KEY")

    # 6. KeyboardInterrupt -> exit code 130
    def _raise_kb(_prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("getpass.getpass", _raise_kb)
    assert main(["encrypt", str(vault)]) == 130
    assert "aborted" in capsys.readouterr().err.lower()


def test_format_duration_helper() -> None:
    assert _format_duration(-1.0) == "0.00s"
    assert _format_duration(0.25) == "0.25s"
    assert _format_duration(65.5) == "1m 05.5s"
    assert _format_duration(3661.2) == "1h 01m 01.2s"


def test_cli_handles_media_disconnect_eio_during_manifest_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "usb_vault"
    vault.mkdir()
    (vault / "doc.txt").write_text("sensitive", encoding="utf-8")

    assert main(["encrypt", str(vault), "--password", "UsbPass!1"]) == 0
    capsys.readouterr()

    from privvault.path_safety import open_no_follow as orig_open_no_follow

    def _raise_eio_on_manifest(path: Path) -> object:
        if path.name == ".privvault.meta":
            raise OSError(errno.EIO, "Input/output error", str(path))
        return orig_open_no_follow(path)

    monkeypatch.setattr("privvault.manifest.open_no_follow", _raise_eio_on_manifest)

    # All commands that inspect the vault or read the manifest must return EXIT_IO_ERROR
    # with a clear removable/locked media disconnect message and no raw traceback.
    for cmd in (
        ["status", str(vault)],
        ["encrypt", str(vault), "--password", "UsbPass!1"],
        ["decrypt", str(vault), "--password", "UsbPass!1"],
        ["verify", str(vault), "--password", "UsbPass!1"],
    ):
        assert main(cmd) == EXIT_IO_ERROR
        err = capsys.readouterr().err
        assert "Error: I/O error:" in err
        assert "Input/output error" in err
        assert "disconnected" in err.lower()
        assert "Traceback" not in err


def test_cli_handles_io_errors_during_encrypt_decrypt_and_generic_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. OSError(EIO) mid-encrypt (file I/O failure during encrypt_in_place)
    enc_vault = tmp_path / "enc_eio_vault"
    enc_vault.mkdir()
    (enc_vault / "a.txt").write_text("alpha", encoding="utf-8")

    def _raise_eio_encrypt(*_args: object, **_kwargs: object) -> object:
        raise OSError(errno.EIO, "Input/output error", str(enc_vault / "a.txt"))

    monkeypatch.setattr("privvault.state.encrypt_file_in_place", _raise_eio_encrypt)
    assert (
        main(["encrypt", str(enc_vault), "--password", "Pass!1", "--sequential"]) == EXIT_IO_ERROR
    )
    err = capsys.readouterr().err
    assert "Error: I/O error:" in err
    assert "locked, disconnected, or removed" in err
    assert "Traceback" not in err
    monkeypatch.undo()

    # 2. OSError(ENODEV) mid-decrypt
    dec_vault = tmp_path / "dec_enodev_vault"
    dec_vault.mkdir()
    (dec_vault / "b.txt").write_text("beta", encoding="utf-8")
    assert main(["encrypt", str(dec_vault), "--password", "Pass!1"]) == 0
    capsys.readouterr()

    def _raise_enodev_decrypt(*_args: object, **_kwargs: object) -> object:
        raise OSError(errno.ENODEV, "No such device", str(dec_vault))

    monkeypatch.setattr("privvault.state.decrypt_file_in_place", _raise_enodev_decrypt)
    assert (
        main(["decrypt", str(dec_vault), "--password", "Pass!1", "--sequential"]) == EXIT_IO_ERROR
    )
    err = capsys.readouterr().err
    assert "Error: I/O error:" in err
    assert "No such device" in err
    assert "locked, disconnected, or removed" in err
    assert "Traceback" not in err
    monkeypatch.undo()

    # 3. Non-disconnect OSError (e.g., PermissionError / EACCES) -> EXIT_IO_ERROR without media hint
    def _raise_eacces(*_args: object, **_kwargs: object) -> object:
        raise PermissionError(errno.EACCES, "Permission denied", str(dec_vault))

    monkeypatch.setattr("privvault.cli.inspect_vault", _raise_eacces)
    assert main(["decrypt", str(dec_vault), "--password", "Pass!1"]) == EXIT_IO_ERROR
    err = capsys.readouterr().err
    assert "Error: I/O error:" in err
    assert "Permission denied" in err
    assert "disconnected" not in err.lower()
    assert "Traceback" not in err


def test_cli_handles_enospc_broken_pipe_unexpected_error_and_parallel_midbatch_eio(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault = tmp_path / "resilience_vault"
    vault.mkdir()
    for idx in range(8):
        (vault / f"file_{idx:02d}.txt").write_text(f"payload-{idx}", encoding="utf-8")

    # 1. Parallel mid-batch OSError(EIO): fails cleanly, leaves no `.pv.tmp.*` files,
    #    and vault remains resumable.
    from privvault import file_format as ff

    orig_encrypt = ff.encrypt_file_in_place

    def _fail_on_file_03(
        file_path: Path,
        vault_root: Path,
        dek: object,
        cipher: object,
        naming: object,
        **kwargs: object,
    ) -> object:
        if file_path.name == "file_03.txt":
            raise OSError(errno.EIO, "Input/output error", str(file_path))
        return orig_encrypt(file_path, vault_root, dek, cipher, naming, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("privvault.state.encrypt_file_in_place", _fail_on_file_03)
    assert (
        main(["encrypt", str(vault), "--password", "ResPass!1", "--workers", "4"]) == EXIT_IO_ERROR
    )
    err = capsys.readouterr().err
    assert "Error: I/O error:" in err
    assert "locked, disconnected, or removed" in err
    assert "Traceback" not in err
    # No leftover temp files from failed/in-flight workers
    leftover_tmps = [p for p in vault.rglob("*") if p.name.startswith(TEMP_FILE_PREFIX)]
    assert leftover_tmps == []
    monkeypatch.undo()

    # Vault is resumable in `unlocked` state and finishes cleanly once media is back
    assert main(["encrypt", str(vault), "--password", "ResPass!1", "--workers", "4"]) == 0
    capsys.readouterr()

    # 2. OSError(ENOSPC) -> EXIT_IO_ERROR with disk-space hint
    def _raise_enospc(*_args: object, **_kwargs: object) -> object:
        raise OSError(errno.ENOSPC, "No space left on device", str(vault))

    monkeypatch.setattr("privvault.state.decrypt_file_in_place", _raise_enospc)
    assert main(["decrypt", str(vault), "--password", "ResPass!1"]) == EXIT_IO_ERROR
    err = capsys.readouterr().err
    assert "no space left" in err.lower()
    assert "Traceback" not in err
    monkeypatch.undo()

    # 3. BrokenPipeError -> EXIT_IO_ERROR without traceback
    def _raise_broken_pipe(*_args: object, **_kwargs: object) -> object:
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")

    monkeypatch.setattr("privvault.cli.get_vault_status", _raise_broken_pipe)
    assert main(["status", str(vault)]) == EXIT_IO_ERROR
    err = capsys.readouterr().err
    assert "broken pipe" in err.lower()
    assert "Traceback" not in err
    monkeypatch.undo()

    # 4. Unexpected internal Exception -> EXIT_INTERNAL_ERROR by default, re-raised with --debug
    def _raise_runtime(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr("privvault.cli.get_vault_status", _raise_runtime)
    assert main(["status", str(vault)]) == EXIT_INTERNAL_ERROR
    err = capsys.readouterr().err
    assert "Unexpected internal error (RuntimeError): boom" in err
    assert "--debug" in err
    assert "Traceback" not in err

    with pytest.raises(RuntimeError, match="boom"):
        main(["--debug", "status", str(vault)])
    monkeypatch.undo()

    # 5. KeyboardInterrupt during status -> exit 130 without traceback
    def _raise_kb(*_args: object, **_kwargs: object) -> object:
        raise KeyboardInterrupt

    monkeypatch.setattr("privvault.cli.get_vault_status", _raise_kb)
    assert main(["status", str(vault)]) == 130
    err = capsys.readouterr().err
    assert "aborted" in err.lower()
    assert "Traceback" not in err
