"""Integration tests for edge-case files, parallel stress, crash-resume, and tamper resistance."""

from __future__ import annotations

import os
import stat
import struct
from pathlib import Path

import pytest

from privvault.errors import AuthenticationError, FormatError, IntegrityError, PathSafetyError
from privvault.file_format import _FILE_HEADER_STRUCT
from privvault.manifest import manifest_path, with_state, write_manifest_atomic
from privvault.path_safety import ENCRYPTED_SUFFIX, TEMP_FILE_PREFIX, walk_vault_regular_files
from privvault.recovery import generate_recovery_key
from privvault.state import (
    LockedVault,
    PasswordCredential,
    RecoveryCredential,
    UninitializedDir,
    UnlockedVault,
    get_vault_status,
    inspect_vault,
)
from privvault.strategies import (
    Argon2idStrategy,
    ObfuscatedNamingStrategy,
    ParallelThreadExecutor,
    SequentialExecutor,
    SuffixNamingStrategy,
)
from privvault.strategies.cipher import DEFAULT_CHUNK_SIZE, GCM_TAG_SIZE


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for fpath in walk_vault_regular_files(root):
        snap[fpath.relative_to(root).as_posix()] = fpath.read_bytes()
    return snap


def _list_empty_dirs(root: Path) -> set[str]:
    empties: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        if not dirnames and not filenames:
            empties.add(Path(dirpath).relative_to(root).as_posix())
    return empties


@pytest.mark.parametrize("naming_cls", [ObfuscatedNamingStrategy, SuffixNamingStrategy])
def test_file_and_path_edge_cases_roundtrip(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    naming_cls: type[ObfuscatedNamingStrategy] | type[SuffixNamingStrategy],
) -> None:
    """Cover 0B, 1B, 64KiB +/- 1, multi-MB, Unicode, 7-level nesting, empty dirs, and read-only."""
    root = tmp_path / "edge_vault"
    root.mkdir()

    # Empty directories at multiple depths
    empty_dirs = [
        "empty_top",
        "nested/empty_mid",
        "l1/l2/l3/l4/l5/l6/empty_deep",
    ]
    for d in empty_dirs:
        (root / d).mkdir(parents=True, exist_ok=True)

    expected: dict[str, bytes] = {
        "zero_bytes.bin": b"",
        "one_byte.bin": b"\x42",
        "chunk_minus_1.bin": os.urandom(DEFAULT_CHUNK_SIZE - 1),
        "chunk_exact.bin": os.urandom(DEFAULT_CHUNK_SIZE),
        "chunk_plus_1.bin": os.urandom(DEFAULT_CHUNK_SIZE + 1),
        "multi_mb.bin": os.urandom(2 * 1024 * 1024 + 512 * 1024 + 17),  # ~2.5 MiB
        "机密文档_2026.txt": "中文内容测试 — 机密数据\n".encode(),
        "résumé_été_naïve.pdf": b"%PDF-1.4 accented content",
        "spaces & parens/project plan (final v2).docx": b"spaces and parentheses payload",
        "emoji_dir 🔐/notes (draft).md": b"# Secret notes\n",
        "l1/l2/l3/l4/l5/l6/l7/deep_file.bin": os.urandom(4096),
        "readonly_archive.txt": b"read-only attribute test",
    }

    for rel, content in expected.items():
        fpath = root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(content)

    # Mark one file read-only (Windows attribute edge case)
    os.chmod(root / "readonly_archive.txt", stat.S_IREAD)

    uninit = inspect_vault(root)
    assert isinstance(uninit, UninitializedDir)
    init_res = uninit.init_and_lock(
        "EdgeCasePass!2026",
        naming_strategy=naming_cls(),
        kdf_strategy=fast_kdf,
        executor=ParallelThreadExecutor(max_workers=4),
    )
    assert init_res.summary.files_processed == len(expected)
    assert _list_empty_dirs(root) == set(empty_dirs)
    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in root.rglob("*"))

    with init_res.vault.authenticate(PasswordCredential("EdgeCasePass!2026")) as auth:
        verified = auth.verify_all(executor=ParallelThreadExecutor(max_workers=4))
        assert verified.summary.files_processed == len(expected)
        assert verified.summary.total_plaintext_bytes == sum(len(v) for v in expected.values())

        unlock_res = auth.decrypt_in_place(
            executor=ParallelThreadExecutor(max_workers=4),
            remove_meta=True,
        )
        assert isinstance(unlock_res.vault, UninitializedDir)

    assert not manifest_path(root).exists()
    assert _list_empty_dirs(root) == set(empty_dirs)
    assert _snapshot_tree(root) == expected


@pytest.mark.parametrize("naming_cls", [ObfuscatedNamingStrategy, SuffixNamingStrategy])
def test_parallel_vs_sequential_identical_tree_with_60_files(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    naming_cls: type[ObfuscatedNamingStrategy] | type[SuffixNamingStrategy],
) -> None:
    """Verify ParallelThreadExecutor (60 files) matches SequentialExecutor byte-for-byte."""
    par_root = tmp_path / "par_vault"
    seq_root = tmp_path / "seq_vault"
    par_root.mkdir()
    seq_root.mkdir()

    expected: dict[str, bytes] = {}
    for i in range(60):
        subdir = f"group_{i % 6}/sub_{i % 3}"
        rel = f"{subdir}/file_{i:03d}.bin"
        # Mix sizes across 0B, small, and multi-chunk
        size = 0 if i % 15 == 0 else (DEFAULT_CHUNK_SIZE + i * 37 if i % 10 == 0 else (i + 1) * 127)
        data = os.urandom(size)
        expected[rel] = data
        for base in (par_root, seq_root):
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)

    par_exec = ParallelThreadExecutor(max_workers=8)
    seq_exec = SequentialExecutor()

    par_init = inspect_vault(par_root).init_and_lock(  # type: ignore[union-attr]
        "StressPass!1", naming_strategy=naming_cls(), kdf_strategy=fast_kdf, executor=par_exec
    )
    seq_init = inspect_vault(seq_root).init_and_lock(  # type: ignore[union-attr]
        "StressPass!1", naming_strategy=naming_cls(), kdf_strategy=fast_kdf, executor=seq_exec
    )

    assert par_init.summary.files_processed == 60
    assert seq_init.summary.files_processed == 60
    assert par_init.summary.total_plaintext_bytes == seq_init.summary.total_plaintext_bytes

    with par_init.vault.authenticate(PasswordCredential("StressPass!1")) as auth_p:
        auth_p.decrypt_in_place(executor=par_exec)
    with seq_init.vault.authenticate(PasswordCredential("StressPass!1")) as auth_s:
        auth_s.decrypt_in_place(executor=seq_exec)

    par_snap = _snapshot_tree(par_root)
    seq_snap = _snapshot_tree(seq_root)
    assert par_snap == expected
    assert seq_snap == expected
    assert par_snap == seq_snap


@pytest.mark.parametrize("naming_cls", [ObfuscatedNamingStrategy, SuffixNamingStrategy])
def test_crash_resume_with_leftover_temp_files_encrypt_and_decrypt(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    naming_cls: type[ObfuscatedNamingStrategy] | type[SuffixNamingStrategy],
) -> None:
    """Simulate mid-encrypt and mid-decrypt crashes with stale `.pv.tmp.*` files and resume."""
    root = tmp_path / "crash_vault"
    (root / "sub").mkdir(parents=True)

    initial_files = {
        "a.txt": b"file alpha",
        "b.txt": b"file beta",
        "sub/c.bin": os.urandom(DEFAULT_CHUNK_SIZE + 500),
    }
    for rel, data in initial_files.items():
        (root / rel).write_bytes(data)

    # Initial lock
    init_res = inspect_vault(root).init_and_lock(  # type: ignore[union-attr]
        "CrashPass!1",
        naming_strategy=naming_cls(),
        kdf_strategy=fast_kdf,
        executor=SequentialExecutor(),
    )

    # --- Simulate mid-encryption crash ---
    # Manifest is still `unlocked`, 3 files are already `.pvf`, 2 plaintext files remain,
    # and 2 leftover `.pv.tmp.*` temp files exist (one read-only in a subdir).
    with init_res.vault.authenticate(PasswordCredential("CrashPass!1")) as auth:
        unlocked_manifest = with_state(init_res.vault.manifest, "unlocked", auth._dek)
        write_manifest_atomic(root, unlocked_manifest)

    new_plain = {
        "d_pending.txt": b"not yet encrypted before crash",
        "sub/e_pending.bin": os.urandom(2048),
    }
    for rel, data in new_plain.items():
        (root / rel).write_bytes(data)
    expected = {**initial_files, **new_plain}

    stale_tmp1 = root / f"{TEMP_FILE_PREFIX}crashed_enc_1"
    stale_tmp2 = root / "sub" / f"{TEMP_FILE_PREFIX}crashed_enc_2"
    stale_tmp1.write_bytes(b"half-written ciphertext")
    stale_tmp2.write_bytes(b"half-written ciphertext 2")
    os.chmod(stale_tmp2, stat.S_IREAD)

    state = inspect_vault(root)
    assert isinstance(state, UnlockedVault)
    with state.authenticate(PasswordCredential("CrashPass!1")) as auth_u:
        lock_res = auth_u.encrypt_in_place(executor=ParallelThreadExecutor(max_workers=4))
        assert lock_res.summary.files_processed == 2
        assert lock_res.summary.files_skipped == 3

    # All stale temp files must be gone and all 5 files must be `.pvf`
    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in root.rglob("*"))
    all_pvf = list(walk_vault_regular_files(root))
    assert len(all_pvf) == 5
    assert all(p.name.endswith(ENCRYPTED_SUFFIX) for p in all_pvf)

    # --- Simulate mid-decryption crash ---
    # Manifest is still `locked`, 2 files are already decrypted to plaintext,
    # plus a leftover `.pv.tmp.*` partial plaintext temp file exists.
    with lock_res.vault.authenticate(PasswordCredential("CrashPass!1")) as auth_l:
        # Decrypt 2 individual `.pvf` files to simulate a partial decryption run before crash.
        from privvault.file_format import decrypt_file_in_place
        from privvault.strategies.cipher import Aes256GcmChunkCipher

        naming = naming_cls()
        cipher = Aes256GcmChunkCipher(chunk_size=lock_res.vault.manifest.chunk_size)
        for pvf in all_pvf[:2]:
            decrypt_file_in_place(pvf, root, auth_l._dek, cipher, naming)

    stale_dec_tmp = root / "sub" / f"{TEMP_FILE_PREFIX}crashed_dec_partial"
    stale_dec_tmp.write_bytes(b"partial plaintext from crashed decrypt")

    locked_state = inspect_vault(root)
    assert isinstance(locked_state, LockedVault)
    with locked_state.authenticate(PasswordCredential("CrashPass!1")) as auth_resume:
        unlock_res = auth_resume.decrypt_in_place(executor=ParallelThreadExecutor(max_workers=4))
        assert unlock_res.summary.files_skipped == 2
        assert unlock_res.summary.files_processed == 3

    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in root.rglob("*"))
    assert _snapshot_tree(root) == expected


def test_tamper_resistance_comprehensive(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
) -> None:
    """Test bit-flips (magic, header, enc_meta, chunk), swapped chunks, truncation, trailing bytes,
    corrupted/truncated manifest, and valid-checksum-but-wrong recovery key."""
    root = tmp_path / "tamper_vault"
    root.mkdir()
    # Multi-chunk file (> 2 chunks) so we can swap chunks
    payload = b"A" * DEFAULT_CHUNK_SIZE + b"B" * DEFAULT_CHUNK_SIZE + b"C" * 1024
    (root / "multi.bin").write_bytes(payload)

    init_res = inspect_vault(root).init_and_lock(  # type: ignore[union-attr]
        "TamperPass!1",
        naming_strategy=SuffixNamingStrategy(),
        kdf_strategy=fast_kdf,
        executor=SequentialExecutor(),
    )
    pvf = root / "multi.bin.pvf"
    orig_pvf = pvf.read_bytes()

    # Parse header length to locate exact chunk boundaries
    _magic, _ver, _salt, _mn, _bn, _cs, enc_meta_len = _FILE_HEADER_STRUCT.unpack_from(orig_pvf, 0)
    header_end = _FILE_HEADER_STRUCT.size + enc_meta_len
    chunk_frame_len = 5 + DEFAULT_CHUNK_SIZE + GCM_TAG_SIZE

    with init_res.vault.authenticate(PasswordCredential("TamperPass!1")) as auth:
        # 1. Bit-flip in magic
        b_magic = bytearray(orig_pvf)
        b_magic[1] ^= 0xFF
        pvf.write_bytes(bytes(b_magic))
        with pytest.raises(FormatError, match="magic"):
            auth.verify_all(executor=SequentialExecutor())

        # 2. Bit-flip in fixed header (base_nonce)
        b_hdr = bytearray(orig_pvf)
        b_hdr[35] ^= 0x01
        pvf.write_bytes(bytes(b_hdr))
        with pytest.raises(IntegrityError):
            auth.verify_all(executor=SequentialExecutor())

        # 3. Bit-flip in encrypted metadata
        b_meta = bytearray(orig_pvf)
        b_meta[_FILE_HEADER_STRUCT.size + 1] ^= 0x01
        pvf.write_bytes(bytes(b_meta))
        with pytest.raises(IntegrityError):
            auth.verify_all(executor=SequentialExecutor())

        # 4. Bit-flip in ciphertext chunk
        b_chunk = bytearray(orig_pvf)
        b_chunk[header_end + 100] ^= 0x01
        pvf.write_bytes(bytes(b_chunk))
        with pytest.raises(IntegrityError, match="Authentication tag mismatch"):
            auth.verify_all(executor=SequentialExecutor())

        # 5. Swapped chunks (chunk 0 <-> chunk 1)
        header_bytes = orig_pvf[:header_end]
        chunk0 = orig_pvf[header_end : header_end + chunk_frame_len]
        chunk1 = orig_pvf[header_end + chunk_frame_len : header_end + 2 * chunk_frame_len]
        chunk2 = orig_pvf[header_end + 2 * chunk_frame_len :]
        assert struct.unpack_from(">IB", chunk0, 0) == (DEFAULT_CHUNK_SIZE, 0x00)
        assert struct.unpack_from(">IB", chunk1, 0) == (DEFAULT_CHUNK_SIZE, 0x00)
        pvf.write_bytes(header_bytes + chunk1 + chunk0 + chunk2)
        with pytest.raises(IntegrityError, match="Authentication tag mismatch"):
            auth.verify_all(executor=SequentialExecutor())

        # 6. Truncated `.pvf`
        pvf.write_bytes(orig_pvf[:-1])
        with pytest.raises(IntegrityError, match="truncated"):
            auth.verify_all(executor=SequentialExecutor())

        # 7. Appended trailing bytes
        pvf.write_bytes(orig_pvf + b"\xde\xad\xbe\xef")
        with pytest.raises(IntegrityError, match="trailing"):
            auth.verify_all(executor=SequentialExecutor())

        # Restore valid `.pvf`
        pvf.write_bytes(orig_pvf)
        assert auth.verify_all(executor=SequentialExecutor()).summary.files_processed == 1

    # 8. Valid-checksum-but-wrong recovery key
    wrong_rec_raw, wrong_rec_key = generate_recovery_key()
    with wrong_rec_raw, pytest.raises(AuthenticationError, match="incorrect recovery key"):
        init_res.vault.authenticate(RecoveryCredential(wrong_rec_key))

    # 9. Truncated `.privvault.meta` JSON
    mpath = manifest_path(root)
    orig_meta = mpath.read_bytes()
    mpath.write_bytes(orig_meta[: len(orig_meta) // 2])
    with pytest.raises(FormatError):
        inspect_vault(root)
    st = get_vault_status(root)
    assert st.manifest_valid is False
    assert st.manifest_error is not None

    # Restore manifest and verify decrypt still works
    mpath.write_bytes(orig_meta)
    with init_res.vault.authenticate(PasswordCredential("TamperPass!1")) as auth2:
        auth2.decrypt_in_place(executor=SequentialExecutor())
    assert (root / "multi.bin").read_bytes() == payload


def test_symlink_escape_rejected_during_vault_operations(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    """A symlink pointing outside the vault root must abort encrypt/status with PathSafetyError."""
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "ok.txt").write_text("safe", encoding="utf-8")
    outside = tmp_path / "secret_outside.txt"
    outside.write_text("do not touch", encoding="utf-8")

    link = vault / "bad_link.txt"
    try:
        os.symlink(outside, link)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host.")

    with pytest.raises(PathSafetyError, match="symlink escape"):
        get_vault_status(vault)
    with pytest.raises(PathSafetyError, match="symlink escape"):
        inspect_vault(vault).init_and_lock("pw", kdf_strategy=fast_kdf)  # type: ignore[union-attr]
    # External file must be completely untouched
    assert outside.read_text(encoding="utf-8") == "do not touch"
