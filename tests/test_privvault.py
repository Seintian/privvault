"""Comprehensive test suite for privvault."""

from __future__ import annotations

import io
import os
import struct
import tarfile
from pathlib import Path

import pytest

from privvault.cli import main as cli_main
from privvault.crypto import (
    HEADER_MAC_SIZE,
    Argon2Params,
    RecoveryKeyError,
    UnsafeArchiveError,
    VaultAuthenticationError,
    VaultIntegrityError,
    create_header,
    format_recovery_key,
    generate_dek,
    generate_recovery_key,
    parse_recovery_key,
    read_header,
    write_header,
)
from privvault.vault import (
    ChunkEncryptingWriter,
    change_password,
    decrypt_vault,
    encrypt_folder,
    verify_vault,
)

# Lighter Argon2id params for fast unit tests (full default params are tested explicitly too).
FAST_ARGON2 = Argon2Params(memory_cost=8192, time_cost=1, parallelism=1)


def _create_sample_folder(base: Path) -> Path:
    src = base / "secret_folder"
    (src / "nested" / "deep").mkdir(parents=True)
    (src / "empty_subdir").mkdir()

    (src / "notes.txt").write_text("Top secret note: alpha-bravo-charlie\n", encoding="utf-8")
    (src / "nested" / "config.json").write_text('{"api_key": "super-secret-value"}', encoding="utf-8")
    # Multi-chunk binary data (> 3 * 64 KiB) to exercise streaming & chunk indexing.
    (src / "nested" / "deep" / "blob.bin").write_bytes(os.urandom(210 * 1024 + 137))
    # Exact 64 KiB file
    (src / "exact_64k.bin").write_bytes(os.urandom(64 * 1024))
    return src


def _assert_folders_equal(dir_a: Path, dir_b: Path) -> None:
    def collect(root: Path) -> tuple[set[str], dict[str, bytes]]:
        dirs: set[str] = set()
        files: dict[str, bytes] = {}
        for p in root.rglob("*"):
            rel = p.relative_to(root).as_posix()
            if p.is_dir():
                dirs.add(rel)
            elif p.is_file():
                files[rel] = p.read_bytes()
        return dirs, files

    dirs_a, files_a = collect(dir_a)
    dirs_b, files_b = collect(dir_b)
    assert dirs_a == dirs_b
    assert files_a.keys() == files_b.keys()
    for rel, content in files_a.items():
        assert files_b[rel] == content, f"Mismatch in file {rel}"


def test_recovery_key_format_and_checksum() -> None:
    raw, formatted = generate_recovery_key()
    assert len(raw) == 32
    groups = formatted.split("-")
    assert len(groups) == 14
    assert all(len(g) == 4 for g in groups)

    # Roundtrip with mixed case and extra whitespace
    parsed = parse_recovery_key("  " + formatted.lower().replace("-", " ") + "\n")
    assert parsed == raw
    assert format_recovery_key(raw) == formatted

    # Flip one character in the key body -> checksum must catch it
    bad_char = "A" if formatted[0] != "A" else "B"
    tampered = bad_char + formatted[1:]
    with pytest.raises(RecoveryKeyError, match="checksum"):
        parse_recovery_key(tampered)

    # Flip one character in the checksum group -> must catch it
    bad_chk = "A" if formatted[-1] != "A" else "B"
    tampered_chk = formatted[:-1] + bad_chk
    with pytest.raises(RecoveryKeyError, match="checksum"):
        parse_recovery_key(tampered_chk)


def test_encrypt_decrypt_roundtrip_default_argon2(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "archive.pvault"
    out_dir = tmp_path / "restored"

    # Uses real production Argon2id defaults (64 MiB, 3 iterations, 4 lanes).
    enc = encrypt_folder(src, vault_path, password="correct-horse-battery-staple")
    assert enc.verified is True
    assert enc.chunk_count >= 4

    # Filenames and plaintext must not appear in the encrypted vault file.
    vault_bytes = vault_path.read_bytes()
    assert b"notes.txt" not in vault_bytes
    assert b"super-secret-value" not in vault_bytes
    assert b"empty_subdir" not in vault_bytes

    dec = decrypt_vault(vault_path, out_dir, password="correct-horse-battery-staple")
    assert dec.files_extracted == 4
    _assert_folders_equal(src, out_dir)


def test_wrong_password_fails(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    encrypt_folder(src, vault_path, password="right-password", argon2_params=FAST_ARGON2)

    with pytest.raises(VaultAuthenticationError):
        verify_vault(vault_path, password="wrong-password")

    out_dir = tmp_path / "should_not_exist"
    with pytest.raises(VaultAuthenticationError):
        decrypt_vault(vault_path, out_dir, password="wrong-password")
    assert not out_dir.exists()


def test_failover_recovery_key_decryption(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    enc = encrypt_folder(src, vault_path, password="forgotten-password", argon2_params=FAST_ARGON2)

    # Wrong recovery key (valid checksum, different random key) must fail
    _, other_recovery = generate_recovery_key()
    with pytest.raises(VaultAuthenticationError):
        verify_vault(vault_path, recovery_key=other_recovery)

    # Real recovery key unlocks and decrypts cleanly
    out_dir = tmp_path / "recovered"
    decrypt_vault(vault_path, out_dir, recovery_key=enc.recovery_key)
    _assert_folders_equal(src, out_dir)


def test_password_reset_via_recovery_key_preserves_payload(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    enc = encrypt_folder(src, vault_path, password="old-password", argon2_params=FAST_ARGON2)

    # Capture raw ciphertext payload bytes before password change
    with vault_path.open("rb") as f:
        read_header(f)
        payload_before = f.read()

    # Reset password using failover recovery key
    change_password(
        vault_path,
        new_password="brand-new-password",
        recovery_key=enc.recovery_key,
        argon2_params=FAST_ARGON2,
    )

    # Payload ciphertext bytes must be byte-for-byte identical (not re-encrypted)
    with vault_path.open("rb") as f:
        read_header(f)
        payload_after = f.read()
    assert payload_after == payload_before

    # Old password fails
    with pytest.raises(VaultAuthenticationError):
        verify_vault(vault_path, password="old-password")

    # New password works
    out_dir = tmp_path / "decrypted_new_pw"
    decrypt_vault(vault_path, out_dir, password="brand-new-password")
    _assert_folders_equal(src, out_dir)

    # Recovery key still works
    verify_vault(vault_path, recovery_key=enc.recovery_key)


def test_header_tamper_detection(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    encrypt_folder(src, vault_path, password="pw", argon2_params=FAST_ARGON2)
    original = vault_path.read_bytes()

    with vault_path.open("rb") as f:
        header = read_header(f)
        header_end = f.tell()

    # 1. Tamper with HEADER_MAC (last byte of header)
    tampered_mac = bytearray(original)
    tampered_mac[header_end - 1] ^= 0xFF
    mac_path = tmp_path / "tampered_mac.pvault"
    mac_path.write_bytes(bytes(tampered_mac))
    with pytest.raises(VaultAuthenticationError, match="header MAC"):
        verify_vault(mac_path, password="pw")

    # 2. Tamper with the UNUSED recovery slot inside HEADER_JSON while unlocking via password
    idx = original.find(b'"hkdf-sha256"')
    assert idx != -1
    tampered_slot = bytearray(original)
    # Replace "hkdf-sha256" with "hkdf-sha512" (same length, valid JSON, unused by password slot)
    tampered_slot[idx : idx + len(b'"hkdf-sha256"')] = b'"hkdf-sha512"'
    slot_path = tmp_path / "tampered_slot.pvault"
    slot_path.write_bytes(bytes(tampered_slot))
    with pytest.raises(VaultAuthenticationError, match="header MAC"):
        verify_vault(slot_path, password="pw")


def test_chunk_tamper_reorder_and_trailing_detection(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    encrypt_folder(
        src, vault_path, password="pw", chunk_size=32 * 1024, argon2_params=FAST_ARGON2
    )
    original = vault_path.read_bytes()

    with vault_path.open("rb") as f:
        header = read_header(f)
        payload_offset = f.tell()

    # 1. Flip a byte inside the first chunk's ciphertext
    flipped = bytearray(original)
    flipped[payload_offset + 20] ^= 0x01
    flipped_path = tmp_path / "flipped.pvault"
    flipped_path.write_bytes(bytes(flipped))
    with pytest.raises(VaultIntegrityError, match="Authentication tag mismatch"):
        verify_vault(flipped_path, password="pw")

    # 2. Swap chunk 0 and chunk 1 (chunk reordering attack)
    chunk_frames: list[bytes] = []
    pos = payload_offset
    while pos < len(original):
        pt_len, _flags = struct.unpack(">IB", original[pos : pos + 5])
        frame_len = 5 + pt_len + 16
        chunk_frames.append(original[pos : pos + frame_len])
        pos += frame_len
    assert len(chunk_frames) >= 3

    swapped = original[:payload_offset] + chunk_frames[1] + chunk_frames[0] + b"".join(chunk_frames[2:])
    swapped_path = tmp_path / "swapped.pvault"
    swapped_path.write_bytes(swapped)
    with pytest.raises(VaultIntegrityError, match="Authentication tag mismatch"):
        verify_vault(swapped_path, password="pw")

    # 3. Append trailing bytes after the final chunk
    trailing_path = tmp_path / "trailing.pvault"
    trailing_path.write_bytes(original + b"\x00")
    with pytest.raises(VaultIntegrityError, match="trailing"):
        verify_vault(trailing_path, password="pw")


def test_truncation_detection(tmp_path: Path) -> None:
    src = _create_sample_folder(tmp_path)
    vault_path = tmp_path / "vault.pvault"
    encrypt_folder(
        src, vault_path, password="pw", chunk_size=32 * 1024, argon2_params=FAST_ARGON2
    )
    original = vault_path.read_bytes()

    with vault_path.open("rb") as f:
        read_header(f)
        payload_offset = f.tell()

    # Parse chunk boundaries
    chunk_frames: list[bytes] = []
    pos = payload_offset
    while pos < len(original):
        pt_len, _flags = struct.unpack(">IB", original[pos : pos + 5])
        frame_len = 5 + pt_len + 16
        chunk_frames.append(original[pos : pos + frame_len])
        pos += frame_len
    assert len(chunk_frames) >= 2

    # 1. Drop the final chunk completely (ends cleanly on an intermediate chunk boundary)
    dropped_final = original[:payload_offset] + b"".join(chunk_frames[:-1])
    drop_path = tmp_path / "dropped_final.pvault"
    drop_path.write_bytes(dropped_final)
    with pytest.raises(VaultIntegrityError, match="truncated before final chunk"):
        verify_vault(drop_path, password="pw")

    out_dir = tmp_path / "trunc_out"
    with pytest.raises(VaultIntegrityError, match="truncated before final chunk"):
        decrypt_vault(drop_path, out_dir, password="pw")
    assert not out_dir.exists()

    # 2. Truncate mid-chunk
    mid_trunc_path = tmp_path / "mid_trunc.pvault"
    mid_trunc_path.write_bytes(original[:-10])
    with pytest.raises(VaultIntegrityError, match="truncated"):
        verify_vault(mid_trunc_path, password="pw")


def _build_malicious_vault(vault_path: Path, password: str, members: list[tuple[tarfile.TarInfo, bytes]]) -> None:
    dek = generate_dek()
    recovery_raw, _ = generate_recovery_key()
    header = create_header(dek, password, recovery_raw, argon2_params=FAST_ARGON2)
    with vault_path.open("wb") as f_out:
        write_header(f_out, header)
        writer = ChunkEncryptingWriter(f_out, dek, header)
        with tarfile.open(fileobj=writer, mode="w|") as tar:
            for info, content in members:
                if info.isreg():
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
                else:
                    tar.addfile(info)
        writer.finalize()


@pytest.mark.parametrize(
    "bad_name",
    [
        "../escape.txt",
        "subdir/../../escape.txt",
        "/etc/passwd",
        "\\Windows\\System32\\evil.dll",
        "C:\\evil.txt",
        "C:evil.txt",
    ],
)
def test_path_traversal_protection(tmp_path: Path, bad_name: str) -> None:
    vault_path = tmp_path / "malicious.pvault"
    info = tarfile.TarInfo(name=bad_name)
    _build_malicious_vault(vault_path, "pw", [(info, b"pwned")])

    out_dir = tmp_path / "extract_here"
    with pytest.raises(UnsafeArchiveError):
        decrypt_vault(vault_path, out_dir, password="pw")

    assert not (tmp_path / "escape.txt").exists()
    assert not out_dir.exists()


def test_symlink_escape_protection(tmp_path: Path) -> None:
    vault_path = tmp_path / "malicious_symlink.pvault"
    info = tarfile.TarInfo(name="nested/evil_link")
    info.type = tarfile.SYMTYPE
    info.linkname = "../../outside_target"
    _build_malicious_vault(vault_path, "pw", [(info, b"")])

    out_dir = tmp_path / "extract_sym"
    with pytest.raises(UnsafeArchiveError):
        decrypt_vault(vault_path, out_dir, password="pw")
    assert not out_dir.exists()


def test_cli_end_to_end_workflow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src = _create_sample_folder(tmp_path)
    src_copy = tmp_path / "reference_copy"
    # Keep a reference copy to compare after --delete-source deletes `src`.
    import shutil
    shutil.copytree(src, src_copy)

    vault_path = tmp_path / "my_docs.pvault"
    recovery_sheet = tmp_path / "recovery_sheet.txt"

    # 1. encrypt with --recovery-out and --delete-source
    rc = cli_main(
        [
            "encrypt",
            str(src),
            "-o",
            str(vault_path),
            "--recovery-out",
            str(recovery_sheet),
            "--delete-source",
            "--password",
            "initial-pw",
        ]
    )
    assert rc == 0
    assert vault_path.is_file()
    assert recovery_sheet.is_file()
    assert not src.exists()  # deleted after verification

    # Extract recovery key from recovery sheet
    sheet_text = recovery_sheet.read_text(encoding="utf-8")
    rec_lines = [ln.strip() for ln in sheet_text.splitlines() if ln.strip().count("-") == 13]
    assert len(rec_lines) == 1
    recovery_key = rec_lines[0]

    # 2. verify with password and with recovery key
    assert cli_main(["verify", str(vault_path), "--password", "initial-pw"]) == 0
    assert cli_main(["verify", str(vault_path), "--use-recovery", "--recovery-key", recovery_key]) == 0

    # 3. passwd using current password
    assert (
        cli_main(
            [
                "passwd",
                str(vault_path),
                "--password",
                "initial-pw",
                "--new-password",
                "rotated-pw",
            ]
        )
        == 0
    )
    assert cli_main(["verify", str(vault_path), "--password", "initial-pw"]) == 1
    assert cli_main(["verify", str(vault_path), "--password", "rotated-pw"]) == 0

    # 4. recover --action reset-password
    assert (
        cli_main(
            [
                "recover",
                str(vault_path),
                "--action",
                "reset-password",
                "--recovery-key",
                recovery_key,
                "--new-password",
                "recovered-pw",
            ]
        )
        == 0
    )
    assert cli_main(["verify", str(vault_path), "--password", "recovered-pw"]) == 0

    # 5. decrypt with recovered password
    out_pw = tmp_path / "out_pw"
    assert cli_main(["decrypt", str(vault_path), "-o", str(out_pw), "--password", "recovered-pw"]) == 0
    _assert_folders_equal(src_copy, out_pw)

    # 6. recover --action decrypt
    out_rec = tmp_path / "out_rec"
    assert (
        cli_main(
            [
                "recover",
                str(vault_path),
                "--action",
                "decrypt",
                "-o",
                str(out_rec),
                "--recovery-key",
                recovery_key,
            ]
        )
        == 0
    )
    _assert_folders_equal(src_copy, out_rec)
