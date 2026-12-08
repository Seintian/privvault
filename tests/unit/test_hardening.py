"""Unit and integration tests for security hardening, bounds, collisions, and recovery rotation."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from privvault.errors import (
    AuthenticationError,
    FormatError,
    IntegrityError,
    InvalidStateTransitionError,
    PathSafetyError,
)
from privvault.file_format import (
    decrypt_file_in_place,
    encrypt_file_in_place,
    verify_encrypted_file,
)
from privvault.manifest import (
    create_manifest,
    generate_dek,
    manifest_path,
    read_manifest,
    write_manifest_atomic,
)
from privvault.path_safety import (
    TEMP_FILE_PREFIX,
    atomic_write_bytes,
    cleanup_stale_temp_files,
    fsync_dir_safe,
    replace_file_safe,
    unlink_file_safe,
    walk_vault_regular_files,
)
from privvault.recovery import generate_recovery_key
from privvault.state import (
    PasswordCredential,
    RecoveryCredential,
    UninitializedDir,
    inspect_vault,
)
from privvault.strategies.cipher import Aes256GcmChunkCipher
from privvault.strategies.execution import ParallelThreadExecutor
from privvault.strategies.kdf import (
    MAX_ARGON2_MEMORY_COST,
    MAX_ARGON2_PARALLELISM,
    MAX_ARGON2_TIME_COST,
    Argon2idStrategy,
    Argon2Params,
)
from privvault.strategies.naming import ObfuscatedNamingStrategy, SuffixNamingStrategy


def test_relocated_pvf_rejected_on_verify_and_decrypt(tmp_path: Path) -> None:
    """Moving a `.pvf` file to another subdirectory inside the vault must raise IntegrityError."""
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    src = dir_a / "secret.txt"
    src.write_bytes(b"top secret")

    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = ObfuscatedNamingStrategy()
    with generate_dek() as dek:
        res = encrypt_file_in_place(src, tmp_path, dek, cipher, naming)
        relocated = dir_b / res.target_path.name
        res.target_path.rename(relocated)

        with pytest.raises(IntegrityError, match="relocated"):
            verify_encrypted_file(relocated, tmp_path, dek, cipher)
        with pytest.raises(IntegrityError, match="relocated"):
            decrypt_file_in_place(relocated, tmp_path, dek, cipher, naming)


def test_collision_refused_on_suffix_encrypt_and_decrypt(tmp_path: Path) -> None:
    """Suffix-mode encrypt and decrypt must raise FileExistsError instead of overwriting."""
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = SuffixNamingStrategy()

    with generate_dek() as dek:
        # 1. Suffix-mode encrypt refuses to overwrite existing `<name>.pvf`
        plain = tmp_path / "doc.txt"
        plain.write_bytes(b"new plaintext")
        existing_pvf = tmp_path / "doc.txt.pvf"
        existing_pvf.write_bytes(b"existing encrypted file")

        with pytest.raises(FileExistsError, match="Refusing to overwrite"):
            encrypt_file_in_place(plain, tmp_path, dek, cipher, naming)
        assert existing_pvf.read_bytes() == b"existing encrypted file"
        assert plain.exists()

        # 2. Decrypt refuses to overwrite existing plaintext file
        existing_pvf.unlink()
        enc_res = encrypt_file_in_place(plain, tmp_path, dek, cipher, naming)
        plain.write_bytes(b"do not clobber me")

        with pytest.raises(FileExistsError, match="Refusing to overwrite"):
            decrypt_file_in_place(enc_res.target_path, tmp_path, dek, cipher, naming)
        assert plain.read_bytes() == b"do not clobber me"
        assert enc_res.target_path.exists()


def test_encrypt_file_outside_vault_raises_path_safety_error(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"nope")

    with (
        generate_dek() as dek,
        pytest.raises(PathSafetyError, match="escapes vault root"),
    ):
        encrypt_file_in_place(
            outside, vault, dek, Aes256GcmChunkCipher(), ObfuscatedNamingStrategy()
        )


def test_argon2_params_upper_bounds_and_bool_rejection() -> None:
    with pytest.raises(ValueError, match="memory_cost"):
        Argon2Params(memory_cost=MAX_ARGON2_MEMORY_COST + 1)
    with pytest.raises(ValueError, match="time_cost"):
        Argon2Params(time_cost=MAX_ARGON2_TIME_COST + 1)
    with pytest.raises(ValueError, match="parallelism"):
        Argon2Params(parallelism=MAX_ARGON2_PARALLELISM + 1)
    with pytest.raises(ValueError, match="integer"):
        Argon2Params(time_cost=True)
    with pytest.raises(ValueError, match="integer"):
        Argon2Params(memory_cost=True)
    with pytest.raises(ValueError, match="integer"):
        Argon2Params(parallelism=False)

    with pytest.raises(FormatError, match="Malformed Argon2id"):
        Argon2idStrategy.from_metadata(
            {"kdf": "argon2id", "memory_cost": 1024, "time_cost": True, "parallelism": 1}
        )
    with pytest.raises(FormatError, match="Malformed Argon2id"):
        Argon2idStrategy.from_metadata(
            {
                "kdf": "argon2id",
                "memory_cost": MAX_ARGON2_MEMORY_COST + 1024,
                "time_cost": 1,
                "parallelism": 1,
            }
        )


def test_read_manifest_rejects_bool_and_non_string_fields(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    with generate_dek() as dek:
        rec_raw, _ = generate_recovery_key()
        with rec_raw:
            manifest = create_manifest(dek, "pw", rec_raw, password_kdf=fast_kdf)

    base = manifest.to_dict()
    for mutated in (
        {**base, "version": True},
        {**base, "chunk_size": True},
        {**base, "vault_id": 12345},
        {**base, "hmac_sha256": 999},
    ):
        manifest_path(tmp_path).write_text(json.dumps(mutated), encoding="utf-8")
        with pytest.raises(FormatError):
            read_manifest(tmp_path)

    write_manifest_atomic(tmp_path, manifest)
    assert read_manifest(tmp_path).vault_id == manifest.vault_id


def test_preexisting_pvf_rejected_on_init_and_lock(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    (tmp_path / "stray.pvf").write_bytes(b"not a vault file")
    state = inspect_vault(tmp_path)
    assert isinstance(state, UninitializedDir)

    with pytest.raises(FormatError, match=r"\.pvf"):
        state.init_and_lock("pw", kdf_strategy=fast_kdf)
    assert not manifest_path(tmp_path).exists()


def test_consumed_authenticated_session_cannot_be_reused(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    init = UninitializedDir(tmp_path).init_and_lock("pw", kdf_strategy=fast_kdf)

    with init.vault.authenticate(PasswordCredential("pw")) as auth_locked:
        unlock = auth_locked.decrypt_in_place()
        with pytest.raises(InvalidStateTransitionError, match="already been closed"):
            auth_locked.rotate_password("new-pw", kdf_strategy=fast_kdf)
        with pytest.raises(InvalidStateTransitionError, match="already been closed"):
            auth_locked.decrypt_in_place()

    unlocked = unlock.vault
    assert not isinstance(unlocked, UninitializedDir)
    with unlocked.authenticate(PasswordCredential("pw")) as auth_unlocked:
        auth_unlocked.encrypt_in_place()
        with pytest.raises(InvalidStateTransitionError, match="already been closed"):
            auth_unlocked.rotate_password("new-pw", kdf_strategy=fast_kdf)


def test_rotate_recovery_key_locked_and_unlocked(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    (tmp_path / "data.txt").write_text("sensitive", encoding="utf-8")
    init = UninitializedDir(tmp_path).init_and_lock("pw", kdf_strategy=fast_kdf)
    old_rec = init.recovery_key

    # Illegal transitions before auth / on uninitialized
    with pytest.raises(InvalidStateTransitionError):
        UninitializedDir(tmp_path / "empty").rotate_recovery_key()
    with pytest.raises(InvalidStateTransitionError):
        init.vault.rotate_recovery_key()

    # Rotate recovery key while locked
    with init.vault.authenticate(PasswordCredential("pw")) as auth:
        rot1 = auth.rotate_recovery_key()
    assert rot1.recovery_key != old_rec

    # Old recovery key fails; new recovery key succeeds
    with pytest.raises(AuthenticationError):
        rot1.vault.authenticate(RecoveryCredential(old_rec))
    with rot1.vault.authenticate(RecoveryCredential(rot1.recovery_key)) as auth:
        unlock = auth.decrypt_in_place()

    unlocked = unlock.vault
    assert not isinstance(unlocked, UninitializedDir)
    with pytest.raises(InvalidStateTransitionError):
        unlocked.rotate_recovery_key()

    # Rotate recovery key while unlocked
    with unlocked.authenticate(PasswordCredential("pw")) as auth_u:
        rot2 = auth_u.rotate_recovery_key()
    assert rot2.recovery_key != rot1.recovery_key
    with pytest.raises(AuthenticationError):
        rot2.vault.authenticate(RecoveryCredential(rot1.recovery_key))
    with rot2.vault.authenticate(RecoveryCredential(rot2.recovery_key)) as auth_u2:
        auth_u2.encrypt_in_place()


def test_path_safety_atomic_write_and_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "secret.txt"
    atomic_write_bytes(target, b"hello-atomic", fsync_dir=True)
    assert target.read_bytes() == b"hello-atomic"
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # PermissionError fallback in unlink_file_safe & replace_file_safe (Windows read-only semantics)
    monkeypatch.setattr("privvault.path_safety._is_windows", lambda: True)
    ro = tmp_path / "ro.txt"
    ro.write_bytes(b"1")
    calls = {"unlink": 0, "replace": 0}
    orig_unlink = Path.unlink
    orig_replace = os.replace

    def flaky_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == ro and calls["unlink"] == 0:
            calls["unlink"] += 1
            raise PermissionError("simulated readonly")
        orig_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky_unlink)
    unlink_file_safe(ro)
    assert not ro.exists()

    # Missing path PermissionError re-raises when missing_ok=False
    missing = tmp_path / "missing.txt"

    def always_perm(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "unlink", always_perm)
    with pytest.raises(PermissionError):
        unlink_file_safe(missing, missing_ok=False)
    monkeypatch.setattr(Path, "unlink", orig_unlink)

    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_bytes(b"new")
    dst.write_bytes(b"old")

    def flaky_replace(s: object, d: object) -> None:
        if calls["replace"] == 0:
            calls["replace"] += 1
            raise PermissionError("simulated readonly dst")
        orig_replace(s, d)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", flaky_replace)
    replace_file_safe(src, dst)
    assert dst.read_bytes() == b"new"

    # replace_file_safe re-raises when dst does not exist
    src2 = tmp_path / "src2.txt"
    src2.write_bytes(b"x")
    monkeypatch.setattr(
        os,
        "replace",
        lambda _s, _d: (_ for _ in ()).throw(PermissionError("denied")),
    )
    with pytest.raises(PermissionError):
        replace_file_safe(src2, tmp_path / "nonexistent.txt")
    monkeypatch.setattr(os, "replace", orig_replace)

    # fsync_dir_safe ignores OSError on open and fsync
    fsync_dir_safe(tmp_path / "does_not_exist")
    monkeypatch.setattr(
        os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("unsupported fsync"))
    )
    fsync_dir_safe(tmp_path)


def test_cleanup_temps_single_pass_and_symlink_safety(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    sub = vault / "sub"
    sub.mkdir(parents=True)
    (vault / "keep.txt").write_bytes(b"ok")
    stale = sub / f"{TEMP_FILE_PREFIX}stale"
    stale.write_bytes(b"trash")

    # Internal symlink inside vault is safely skipped
    if os.name != "nt":
        (vault / "internal_dir_link").symlink_to(sub)
        (vault / f"{TEMP_FILE_PREFIX}link").symlink_to(vault / "keep.txt")

    files = list(walk_vault_regular_files(vault, cleanup_temps=True))
    assert files == [vault / "keep.txt"]
    assert not stale.exists()

    # Also cover cleanup_stale_temp_files directly with internal symlinks
    stale2 = sub / f"{TEMP_FILE_PREFIX}stale2"
    stale2.write_bytes(b"trash2")
    assert cleanup_stale_temp_files(vault) == 1

    # Escaping symlink rejected
    if os.name != "nt":
        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"ext")
        (vault / f"{TEMP_FILE_PREFIX}escape").symlink_to(outside)
        with pytest.raises(PathSafetyError):
            cleanup_stale_temp_files(vault)


def test_parallel_executor_preserves_order_and_cancels_on_error() -> None:
    executor = ParallelThreadExecutor(max_workers=4)
    items = list(range(20))
    assert executor.map(lambda x: x * 3, items) == [x * 3 for x in items]

    def boom(x: int) -> int:
        if x == 5:
            raise RuntimeError("worker failure")
        return x

    with pytest.raises(RuntimeError, match="worker failure"):
        executor.map(boom, items)


def test_parallel_executor_lpt_scheduling_and_bounded_window() -> None:
    """ParallelThreadExecutor schedules highest-cost items first and bounds in-flight tasks."""
    import threading
    import time

    with pytest.raises(ValueError, match="max_in_flight"):
        ParallelThreadExecutor(max_workers=2, max_in_flight=0)

    # Verify bounded in-flight window and exact order preservation
    executor = ParallelThreadExecutor(max_workers=2, max_in_flight=2)
    lock = threading.Lock()
    active = 0
    peak_active = 0
    started_order: list[int] = []

    def work(item: int) -> int:
        nonlocal active, peak_active
        with lock:
            active += 1
            peak_active = max(peak_active, active)
            started_order.append(item)
        time.sleep(0.01)
        with lock:
            active -= 1
        return item * 10

    items = [1, 5, 2, 100, 3, 50]
    results = executor.map(work, items, cost_fn=lambda x: x)
    assert results == [10, 50, 20, 1000, 30, 500]
    assert peak_active <= 2
    # Largest-cost items (100, 50) must be dispatched among the very first tasks
    assert 100 in started_order[:2]
    assert 50 in started_order[:2]


def test_cipher_short_reads_no_readinto_and_invalid_nonce() -> None:
    """Cipher handles custom BinaryIO without `readinto`, short reads, and bad base_nonce."""
    import io

    from privvault.strategies.cipher import Aes256GcmChunkCipher, read_exact

    class _ChunkedReader:
        """Minimal BinaryIO-like reader returning at most 3 bytes per read() and no readinto()."""

        def __init__(self, data: bytes) -> None:
            self._buf = data
            self._pos = 0

        def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._buf):
                return b""
            take = 3 if n < 0 else min(3, n)
            out = self._buf[self._pos : self._pos + take]
            self._pos += len(out)
            return out

    payload = b"0123456789abcdef" * 5
    assert read_exact(_ChunkedReader(payload), 10) == payload[:10]  # type: ignore[arg-type]

    cipher = Aes256GcmChunkCipher(chunk_size=16)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)

    out_enc = io.BytesIO()
    enc_stats = cipher.encrypt_stream(
        _ChunkedReader(payload),  # type: ignore[arg-type]
        out_enc,
        key,
        header_hash,
        base_nonce,
    )
    assert enc_stats.total_plaintext_bytes == len(payload)

    out_dec = io.BytesIO()
    dec_stats = cipher.decrypt_stream(
        _ChunkedReader(out_enc.getvalue()),  # type: ignore[arg-type]
        out_dec,
        key,
        header_hash,
        base_nonce,
    )
    assert dec_stats.total_plaintext_bytes == len(payload)
    assert out_dec.getvalue() == payload

    with pytest.raises(IntegrityError, match="Invalid base nonce"):
        cipher.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), key, header_hash, b"short")
    with pytest.raises(IntegrityError, match="Invalid base nonce"):
        cipher.decrypt_stream(io.BytesIO(b"x"), io.BytesIO(), key, header_hash, b"short")


def test_recovery_key_non_canonical_trailing_bits_rejected() -> None:
    """A 52-char Base32 key with non-zero trailing padding bits must fail canonical validation."""
    from privvault.errors import RecoveryKeyError
    from privvault.recovery import _recovery_checksum, parse_recovery_key

    # 32 bytes = 256 bits; 52 Base32 chars = 260 bits (4 trailing bits must be zero).
    # All-zero 32 bytes encodes to 52 'A's; changing the 52nd char to 'B' sets a trailing bit
    # while still decoding to 32 zero bytes!
    non_canonical_key = "A" * 51 + "B"
    checksum = _recovery_checksum(b"\x00" * 32)
    combined = non_canonical_key + checksum
    formatted = "-".join(combined[i : i + 4] for i in range(0, len(combined), 4))
    with pytest.raises(RecoveryKeyError, match="trailing bits"):
        parse_recovery_key(formatted)


def test_atomic_write_bytes_cleans_temp_on_failure_and_verify_skips_plaintext(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "fail.bin"
    monkeypatch.setattr(
        "privvault.path_safety.replace_file_safe",
        lambda _s, _d: (_ for _ in ()).throw(OSError("simulated replace failure")),
    )
    with pytest.raises(OSError, match="simulated replace failure"):
        atomic_write_bytes(target, b"data")
    assert not target.exists()
    assert not list(tmp_path.glob(f"{TEMP_FILE_PREFIX}*"))
    monkeypatch.undo()

    # verify_all skips stray plaintext files inside a locked vault
    vault = tmp_path / "locked_with_stray"
    vault.mkdir()
    (vault / "enc_me.txt").write_text("ok", encoding="utf-8")
    init = UninitializedDir(vault).init_and_lock("pw", kdf_strategy=fast_kdf)
    (vault / "stray_plain.txt").write_text("ignored", encoding="utf-8")
    with init.vault.authenticate(PasswordCredential("pw")) as auth:
        verified = auth.verify_all()
    assert verified.summary.files_processed == 1
    assert verified.summary.files_skipped == 1


def test_audit_regressions_argon2_ratio_large_chunk_and_no_overwrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover Argon2 memory_cost>=8*p, large-chunk cipher path, atomic no-overwrite, and rel_path."""
    import io

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from privvault.file_format import (
        _FILE_HEADER_STRUCT,
        PVF_MAGIC,
        PVF_VERSION,
        _decrypt_and_validate_metadata,
        _meta_aad,
        derive_file_subkey,
        read_file_header,
    )
    from privvault.path_safety import place_file_no_overwrite

    # 1. Argon2 invariant: memory_cost < 8 * parallelism rejected at param construction & parse
    with pytest.raises(ValueError, match="8 \\* parallelism"):
        Argon2Params(memory_cost=16, time_cost=1, parallelism=4)
    with pytest.raises(FormatError, match="Malformed Argon2id"):
        Argon2idStrategy.from_metadata(
            {"kdf": "argon2id", "memory_cost": 16, "time_cost": 1, "parallelism": 4}
        )

    # 2. Large chunk_size (>256 KiB) uses read_exact streaming path cleanly (empty & non-empty)
    big_cipher = Aes256GcmChunkCipher(chunk_size=512 * 1024)
    key = os.urandom(32)
    hhash = os.urandom(32)
    bnonce = os.urandom(12)
    for sample in (b"", b"small payload under 512 KiB"):
        enc = io.BytesIO()
        big_cipher.encrypt_stream(io.BytesIO(sample), enc, key, hhash, bnonce)
        dec = io.BytesIO()
        big_cipher.decrypt_stream(io.BytesIO(enc.getvalue()), dec, key, hhash, bnonce)
        assert dec.getvalue() == sample

    # 3. place_file_no_overwrite atomic link + EXDEV/EPERM fallback
    src = tmp_path / "src_atomic.bin"
    dst = tmp_path / "dst_atomic.bin"
    src.write_bytes(b"v1")
    place_file_no_overwrite(src, dst)
    assert dst.read_bytes() == b"v1"
    assert not src.exists()

    src2 = tmp_path / "src2_atomic.bin"
    src2.write_bytes(b"v2")
    with pytest.raises(FileExistsError):
        place_file_no_overwrite(src2, dst)

    # Simulate filesystem without hard-link support (e.g. FAT32)
    dst_fat = tmp_path / "dst_fat.bin"
    monkeypatch.setattr(os, "link", lambda _s, _d: (_ for _ in ()).throw(OSError("EPERM")))
    place_file_no_overwrite(src2, dst_fat)
    assert dst_fat.read_bytes() == b"v2"
    monkeypatch.undo()

    # 4. Inconsistent meta.name vs rel_path basename rejected with FormatError
    with generate_dek() as dek:
        salt = os.urandom(16)
        mnonce = os.urandom(12)
        raw_meta = json.dumps({"name": "a.txt", "rel_path": "sub/b.txt"}).encode("utf-8")
        fixed = _FILE_HEADER_STRUCT.pack(
            PVF_MAGIC, PVF_VERSION, salt, mnonce, bnonce, 64, len(raw_meta) + 16
        )
        with derive_file_subkey(dek, salt) as subkey:
            enc_meta = AESGCM(subkey.expose()).encrypt(mnonce, raw_meta, _meta_aad(fixed))
            hdr = read_file_header(io.BytesIO(fixed + enc_meta))
            with pytest.raises(FormatError, match="Inconsistent"):
                _decrypt_and_validate_metadata(hdr, subkey, tmp_path)

    # 5. Escaping .pv.tmp.* symlink rejected even when cleanup_temps=False
    if os.name != "nt":
        vdir = tmp_path / "sym_check"
        vdir.mkdir()
        outside = tmp_path / "outside_secret.txt"
        outside.write_bytes(b"ext")
        (vdir / f"{TEMP_FILE_PREFIX}evil").symlink_to(outside)
        with pytest.raises(PathSafetyError):
            list(walk_vault_regular_files(vdir, cleanup_temps=False))

    # 6. Parse-don't-validate: read_manifest rejects malformed key slots upfront
    bad_dir = tmp_path / "bad_slots"
    bad_dir.mkdir()
    fast = Argon2idStrategy(Argon2Params(memory_cost=1024, time_cost=1, parallelism=1))
    with generate_dek() as dek:
        rec_raw, _ = generate_recovery_key()
        with rec_raw:
            valid_manifest = create_manifest(dek, "pw", rec_raw, password_kdf=fast)
    base = valid_manifest.to_dict()
    for bad_slots in (
        {"password": {}, "recovery": base["slots"]["recovery"]},
        {"password": "not-a-dict", "recovery": base["slots"]["recovery"]},
        {
            "password": {**base["slots"]["password"], "nonce": "AAAA"},
            "recovery": base["slots"]["recovery"],
        },
        {
            "password": base["slots"]["password"],
            "recovery": {**base["slots"]["recovery"], "salt": "AA=="},
        },
        {
            "password": base["slots"]["password"],
            "recovery": {**base["slots"]["recovery"], "wrapped_dek": "AAAA"},
        },
    ):
        manifest_path(bad_dir).write_text(
            json.dumps({**base, "slots": bad_slots}), encoding="utf-8"
        )
        with pytest.raises(FormatError):
            read_manifest(bad_dir)
