"""Comprehensive tests for security hardening features (L37, L46-L51, L66)."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

import pytest

from privvault.cli import main, sanitize_terminal_text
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
    peek_encrypted_file_metadata,
    read_file_header,
)
from privvault.manifest import (
    manifest_backup_path,
    manifest_path,
    read_manifest,
    restore_manifest_from_backup,
    unwrap_dek_with_password,
)
from privvault.path_safety import (
    LOCK_FILENAME,
    assert_safe_vault_target,
    detect_cloud_sync_hazards,
    detect_cow_filesystem,
    normalize_relative_path,
    open_no_follow,
    secure_unlink_file,
    validate_safe_filename,
    vault_lock,
    walk_vault_regular_files,
)
from privvault.secret import SecretBytes
from privvault.state import (
    LockedVault,
    PasswordCredential,
    RecoveryCredential,
    UninitializedDir,
    UnlockedVault,
    inspect_vault,
)
from privvault.strategies.cipher import MAX_CHUNK_SIZE, Aes256GcmChunkCipher
from privvault.strategies.kdf import Argon2idStrategy
from privvault.strategies.naming import ObfuscatedNamingStrategy

# ---------------------------------------------------------------------------
# L37: True DEK Rotation (--rekey)
# ---------------------------------------------------------------------------


def test_passwd_rekey_rotates_dek_reencrypts_files_and_revokes_old_dek(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`passwd --rekey` rotates Master DEK, re-encrypts every .pvf, and invalidates old DEK."""
    vault = tmp_path / "rekey_vault"
    vault.mkdir()
    (vault / "a.txt").write_bytes(b"secret-alpha-" * 100)
    (vault / "empty.bin").write_bytes(b"")
    rec_out = tmp_path / "rekey_recovery.txt"

    assert main(["encrypt", str(vault), "--password", "OldPass!1", "--quiet"]) == 0
    old_manifest = read_manifest(vault)
    old_dek = unwrap_dek_with_password(old_manifest, "OldPass!1")
    pvf_files = list(walk_vault_regular_files(vault))
    assert len(pvf_files) == 2
    old_salts = {}
    for p in pvf_files:
        with p.open("rb") as f:
            old_salts[p] = read_file_header(f).file_salt

    # Normal passwd without --rekey prints KEK-only note and rejects --recovery-out
    assert (
        main(
            [
                "passwd",
                str(vault),
                "--password",
                "OldPass!1",
                "--new-password",
                "MidPass!2",
                "--recovery-out",
                str(rec_out),
            ]
        )
        == 1
    )
    capsys.readouterr()

    assert (
        main(
            [
                "passwd",
                str(vault),
                "--password",
                "OldPass!1",
                "--new-password",
                "MidPass!2",
            ]
        )
        == 0
    )
    assert "use --rekey" in capsys.readouterr().out

    # Full DEK rotation with --rekey
    assert (
        main(
            [
                "passwd",
                str(vault),
                "--password",
                "MidPass!2",
                "--new-password",
                "NewPass!3",
                "--rekey",
                "--recovery-out",
                str(rec_out),
            ]
        )
        == 0
    )
    assert rec_out.is_file()
    new_manifest = read_manifest(vault)
    assert new_manifest.vault_id == old_manifest.vault_id
    new_dek = unwrap_dek_with_password(new_manifest, "NewPass!3")
    assert not old_dek.constant_time_equals(new_dek)

    # Every .pvf file has a brand-new salt and CANNOT be decrypted with old_dek
    for p in pvf_files:
        with p.open("rb") as f:
            assert read_file_header(f).file_salt != old_salts[p]
        assert peek_encrypted_file_metadata(p, vault, old_dek) is None
        assert peek_encrypted_file_metadata(p, vault, new_dek) is not None

    # Old password fails; new password decrypts identically
    locked = inspect_vault(vault)
    assert isinstance(locked, LockedVault)
    with pytest.raises(AuthenticationError):
        locked.authenticate(PasswordCredential("MidPass!2"))

    assert main(["decrypt", str(vault), "--password", "NewPass!3", "--quiet"]) == 0
    assert (vault / "a.txt").read_bytes() == b"secret-alpha-" * 100
    assert (vault / "empty.bin").read_bytes() == b""
    old_dek.zeroize()
    new_dek.zeroize()


def test_rekey_password_on_unlocked_vault(tmp_path: Path, fast_kdf: Argon2idStrategy) -> None:
    vault = tmp_path / "unlocked_rekey"
    vault.mkdir()
    (vault / "doc.txt").write_text("hello", encoding="utf-8")

    init = UninitializedDir(vault).init_and_lock("Pass1!", kdf_strategy=fast_kdf)
    with init.vault.authenticate(PasswordCredential("Pass1!")) as auth:
        unlocked = auth.decrypt_in_place().vault
    assert isinstance(unlocked, UnlockedVault)

    with unlocked.authenticate(PasswordCredential("Pass1!")) as auth_u:
        rekey_res = auth_u.rekey_password("Pass2!", kdf_strategy=fast_kdf)

    assert isinstance(rekey_res.vault, UnlockedVault)
    with rekey_res.vault.authenticate(RecoveryCredential(rekey_res.recovery_key)) as auth_rec:
        auth_rec.encrypt_in_place()
    assert isinstance(inspect_vault(vault), LockedVault)


def test_cipher_rekey_stream_edge_cases() -> None:
    cipher = Aes256GcmChunkCipher(chunk_size=32)
    k1, k2 = os.urandom(32), os.urandom(32)
    h1, h2 = os.urandom(32), os.urandom(32)
    n1, n2 = os.urandom(12), os.urandom(12)
    payload = os.urandom(70)

    enc1 = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(payload), enc1, k1, h1, n1)

    enc2 = io.BytesIO()
    stats = cipher.rekey_stream(io.BytesIO(enc1.getvalue()), enc2, k1, h1, n1, k2, h2, n2)
    assert stats.total_plaintext_bytes == len(payload)

    dec = io.BytesIO()
    cipher.decrypt_stream(io.BytesIO(enc2.getvalue()), dec, k2, h2, n2)
    assert dec.getvalue() == payload

    # Error paths: bad nonce, bad max_chunk_size, tampered tag, truncated, trailing
    with pytest.raises(IntegrityError, match="nonce"):
        cipher.rekey_stream(io.BytesIO(b""), io.BytesIO(), k1, h1, b"short", k2, h2, n2)
    with pytest.raises(ValueError, match="max_chunk_size"):
        cipher.rekey_stream(
            io.BytesIO(b""), io.BytesIO(), k1, h1, n1, k2, h2, n2, max_chunk_size=MAX_CHUNK_SIZE + 1
        )
    bad = bytearray(enc1.getvalue())
    bad[10] ^= 0x01
    with pytest.raises(IntegrityError, match="Authentication tag mismatch"):
        cipher.rekey_stream(io.BytesIO(bad), io.BytesIO(), k1, h1, n1, k2, h2, n2)
    with pytest.raises(IntegrityError, match="trailing"):
        cipher.rekey_stream(
            io.BytesIO(enc1.getvalue() + b"\x00"), io.BytesIO(), k1, h1, n1, k2, h2, n2
        )


# ---------------------------------------------------------------------------
# L46: Post-Replace Unlink Failure Duplicate .pvf Deduplication
# ---------------------------------------------------------------------------


def test_crash_resume_deduplicates_leftover_plaintext_after_unlink_failure(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
) -> None:
    """If both plaintext and its valid obfuscated .pvf exist, resume unlinks plaintext cleanly."""
    vault = tmp_path / "dup_vault"
    vault.mkdir()
    doc = vault / "report.txt"
    doc.write_bytes(b"quarterly-numbers")

    init = UninitializedDir(vault).init_and_lock("Resume!1", kdf_strategy=fast_kdf)
    # Simulate an unlocked/interrupted manifest where both `report.txt` AND its valid `.pvf` exist
    with init.vault.authenticate(PasswordCredential("Resume!1")) as auth:
        unlocked = auth.decrypt_in_place().vault
    assert isinstance(unlocked, UnlockedVault)

    # Encrypt doc directly so we have its valid .pvf, then recreate the leftover plaintext copy
    dek = unwrap_dek_with_password(unlocked.manifest, "Resume!1")
    enc_res = encrypt_file_in_place(
        doc, vault, dek, Aes256GcmChunkCipher(), ObfuscatedNamingStrategy()
    )
    dek.zeroize()
    doc.write_bytes(b"quarterly-numbers")  # simulates crash before unlink_file_safe(doc)

    # Re-locking must verify existing .pvf, unlink doc, and NOT create a second .pvf!
    with unlocked.authenticate(PasswordCredential("Resume!1")) as auth_u:
        lock_res = auth_u.encrypt_in_place()

    pvf_files = list(walk_vault_regular_files(vault))
    assert pvf_files == [enc_res.target_path.resolve()]
    assert not doc.exists()

    # Subsequent decrypt must succeed cleanly with zero FileExistsError
    with lock_res.vault.authenticate(PasswordCredential("Resume!1")) as auth_l:
        auth_l.decrypt_in_place()
    assert doc.read_bytes() == b"quarterly-numbers"


# ---------------------------------------------------------------------------
# L47: Exclusive Vault Lock & Cloud-Sync Hazard Guard
# ---------------------------------------------------------------------------


def test_vault_lock_blocks_concurrent_access_and_cleans_up(tmp_path: Path) -> None:
    vault = tmp_path / "lock_vault"
    vault.mkdir()
    lock_file = vault / LOCK_FILENAME

    with vault_lock(vault):
        assert lock_file.exists()
        with (
            pytest.raises(InvalidStateTransitionError, match="locked by another privvault"),
            vault_lock(vault),
        ):
            pass
    assert not lock_file.exists()


def test_cloud_sync_guard_blocks_without_force_and_allows_with_force(tmp_path: Path) -> None:
    dropbox_dir = tmp_path / "Dropbox" / "my_vault"
    dropbox_dir.mkdir(parents=True)
    (dropbox_dir / "note.txt").write_text("hi", encoding="utf-8")

    hazards = detect_cloud_sync_hazards(dropbox_dir)
    assert hazards

    # Blocked without --force
    assert main(["encrypt", str(dropbox_dir), "--password", "Cloud!1", "--quiet"]) == 1
    assert not manifest_path(dropbox_dir).exists()

    # Allowed with --force
    assert main(["encrypt", str(dropbox_dir), "--password", "Cloud!1", "--force", "--quiet"]) == 0
    assert manifest_path(dropbox_dir).exists()

    # Conflict file detection
    conflict_vault = tmp_path / "local_vault"
    conflict_vault.mkdir()
    (conflict_vault / "doc (user's conflicted copy 2026-12-08).txt").write_text("x")
    assert any("conflict" in h.lower() for h in detect_cloud_sync_hazards(conflict_vault))


# ---------------------------------------------------------------------------
# L48: CoW Filesystem Detection
# ---------------------------------------------------------------------------


def test_detect_cow_filesystem_linux_and_macos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("privvault.path_safety._platform_name", lambda: "darwin")
    assert detect_cow_filesystem(tmp_path) == "apfs"

    monkeypatch.setattr("privvault.path_safety._platform_name", lambda: "linux")
    fake_mountinfo = (
        f"20 1 0:20 / / rw,relatime - ext4 /dev/sda1 rw\n"
        f"21 20 0:21 / {tmp_path.resolve()} rw,relatime - btrfs /dev/nvme0n1 rw\n"
    )
    monkeypatch.setattr(Path, "read_text", lambda _self, **_kw: fake_mountinfo)
    assert detect_cow_filesystem(tmp_path) == "btrfs"


# ---------------------------------------------------------------------------
# L49: Conservative Cross-Platform Filenames & Case-Insensitive Collision Guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_name",
    [
        "CON",
        "con.txt",
        "NUL",
        "PRN.tar.gz",
        "AUX",
        "COM1",
        "LPT9.log",
        "trailing.",
        "trailing ",
        "bad<char>.txt",
        'quote".txt',
        "pipe|name.txt",
        "wild*card?.txt",
        "ctrl\x07bell.txt",
        "ansi\x1b[31m.txt",
        LOCK_FILENAME,
    ],
)
def test_validate_safe_filename_rejects_cross_platform_hazards(bad_name: str) -> None:
    with pytest.raises(PathSafetyError):
        validate_safe_filename(bad_name)
    with pytest.raises(PathSafetyError):
        normalize_relative_path(f"sub/{bad_name}")


def test_decrypt_preflight_detects_case_insensitive_collision(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
) -> None:
    """Two .pvf files whose decrypted names differ only by case must abort before mutating disk."""
    vault = tmp_path / "case_vault"
    vault.mkdir()
    f1 = vault / "Report.txt"
    f1.write_text("upper", encoding="utf-8")

    init = UninitializedDir(vault).init_and_lock("Case!1", kdf_strategy=fast_kdf)
    dek = unwrap_dek_with_password(init.vault.manifest, "Case!1")

    # Create a second .pvf in the same directory whose authenticated name is "report.txt"
    f2 = vault / "report.txt"
    f2.write_text("lower", encoding="utf-8")
    encrypt_file_in_place(f2, vault, dek, Aes256GcmChunkCipher(), ObfuscatedNamingStrategy())
    dek.zeroize()

    with (
        init.vault.authenticate(PasswordCredential("Case!1")) as auth,
        pytest.raises(FileExistsError, match="Case-insensitive filename collision"),
    ):
        auth.decrypt_in_place()

    # Neither file should have been decrypted onto disk
    assert not f1.exists()
    assert not f2.exists()
    assert len(list(walk_vault_regular_files(vault))) == 2


# ---------------------------------------------------------------------------
# L50: Preserve POSIX Mode Bits (SUID-Stripped) & Timestamps
# ---------------------------------------------------------------------------


def test_encrypt_decrypt_preserves_mtime_and_safe_posix_mode(tmp_path: Path) -> None:
    vault = tmp_path / "attr_vault"
    vault.mkdir()
    script = vault / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    target_mtime_ns = 1_700_000_000_000_000_000
    os.utime(script, ns=(target_mtime_ns, target_mtime_ns))
    if os.name != "nt":
        os.chmod(script, 0o700)

    dek = SecretBytes(os.urandom(32))
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = ObfuscatedNamingStrategy()

    enc_res = encrypt_file_in_place(script, vault, dek, cipher, naming)
    meta = peek_encrypted_file_metadata(enc_res.target_path, vault, dek)
    assert meta is not None
    assert meta.mtime_ns == target_mtime_ns
    assert meta.mode is not None
    assert (meta.mode & ~0o777) == 0

    decrypt_file_in_place(enc_res.target_path, vault, dek, cipher, naming)
    st = script.stat()
    assert abs(st.st_mtime_ns - target_mtime_ns) < 1_000_000_000  # within 1s across FS resolutions
    if os.name != "nt":
        assert stat.S_IMODE(st.st_mode) == 0o700
    dek.zeroize()


# ---------------------------------------------------------------------------
# L51: Accidental Self-Ransomware Guardrail (--force override)
# ---------------------------------------------------------------------------


def test_assert_safe_vault_target_blocks_roots_home_and_system_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Filesystem root & home directory always blocked without force
    root_dir = Path(tmp_path.anchor)
    with pytest.raises(PathSafetyError, match="filesystem root"):
        assert_safe_vault_target(root_dir)
    assert_safe_vault_target(root_dir, force=True)

    with pytest.raises(PathSafetyError, match="home directory"):
        assert_safe_vault_target(Path.home())
    assert_safe_vault_target(Path.home(), force=True)

    # Normal subdirectory is allowed
    safe_dir = tmp_path / "my_docs"
    safe_dir.mkdir()
    assert_safe_vault_target(safe_dir)

    # Windows system directories
    monkeypatch.setattr("privvault.path_safety._is_windows", lambda: True)
    monkeypatch.setattr(Path, "resolve", lambda self: self)
    for win_sys in (Path("C:/Windows"), Path("C:/Windows/System32"), Path("C:/Program Files")):
        with pytest.raises(PathSafetyError, match="Windows system"):
            assert_safe_vault_target(win_sys)

    # POSIX system directories
    monkeypatch.setattr("privvault.path_safety._is_windows", lambda: False)
    for posix_sys in (Path("/etc"), Path("/usr/bin"), Path("/home"), Path("/System/Library")):
        with pytest.raises(PathSafetyError, match="system directory"):
            assert_safe_vault_target(posix_sys)


# ---------------------------------------------------------------------------
# L66: NIST SP 800-88 Single-Pass Zero Wipe (--shred)
# ---------------------------------------------------------------------------


def test_secure_unlink_file_shred_and_cli_shred_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_file = tmp_path / "wipe_me.bin"
    secret_file.write_bytes(b"SENSITIVE" * 1000)

    # Verify secure_unlink_file overwrites with zeros before unlinking
    written_chunks: list[bytes] = []
    orig_open_no_follow = open_no_follow

    class _SpyFile:
        def __init__(self, inner: io.RawIOBase) -> None:
            self._inner = inner

        def __enter__(self) -> _SpyFile:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.close()

        def fileno(self) -> int:
            return self._inner.fileno()

        def seek(self, offset: int) -> int:
            return self._inner.seek(offset)

        def write(self, data: bytes) -> int:
            written_chunks.append(bytes(data))
            return int(self._inner.write(data) or 0)

        def truncate(self, size: int) -> int:
            return self._inner.truncate(size)

    def _spy_open_no_follow(path: Path, mode: str = "rb", *, buffering: int = -1) -> object:
        f = orig_open_no_follow(path, mode, buffering=buffering)
        if path == secret_file and "r+b" in mode:
            return _SpyFile(f)  # type: ignore[arg-type]
        return f

    monkeypatch.setattr("privvault.path_safety.open_no_follow", _spy_open_no_follow)
    secure_unlink_file(secret_file, shred=True)
    assert not secret_file.exists()
    assert sum(len(c) for c in written_chunks) == len(b"SENSITIVE" * 1000)
    assert all(set(c) <= {0} for c in written_chunks)

    # CLI --shred end-to-end + CoW warning
    vault = tmp_path / "shred_vault"
    vault.mkdir()
    (vault / "data.txt").write_text("confidential", encoding="utf-8")
    monkeypatch.setattr("privvault.cli.detect_cow_filesystem", lambda _p: "btrfs")
    assert main(["encrypt", str(vault), "--password", "Shred!1", "--shred"]) == 0
    err = capsys.readouterr().err
    assert "Copy-on-Write" in err
    assert main(["decrypt", str(vault), "--password", "Shred!1", "--quiet"]) == 0
    assert (vault / "data.txt").read_text(encoding="utf-8") == "confidential"


# ---------------------------------------------------------------------------
# L36, L57-L59, L102-L105: Tree Digest, Manifest Backup, Early Recovery Key,
# O_NOFOLLOW, Tightened KDF Caps, ANSI Sanitization, & Depth Guard
# ---------------------------------------------------------------------------


def test_tree_digest_detects_silent_file_deletion_and_rollback(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
) -> None:
    """Deleting a .pvf from a locked vault must fail verify_all and decrypt_in_place."""
    vault = tmp_path / "tree_vault"
    vault.mkdir()
    (vault / "one.txt").write_text("one", encoding="utf-8")
    (vault / "two.txt").write_text("two", encoding="utf-8")

    init = UninitializedDir(vault).init_and_lock("Tree!1", kdf_strategy=fast_kdf)
    assert init.vault.manifest.tree_digest is not None
    pvfs = sorted(walk_vault_regular_files(vault))
    assert len(pvfs) == 2

    # Active adversary silently deletes one `.pvf` file
    pvfs[0].unlink()

    with (
        init.vault.authenticate(PasswordCredential("Tree!1")) as auth,
        pytest.raises(IntegrityError, match="tree digest mismatch"),
    ):
        auth.verify_all()

    with (
        init.vault.authenticate(PasswordCredential("Tree!1")) as auth,
        pytest.raises(IntegrityError, match="tree digest mismatch"),
    ):
        auth.decrypt_in_place()


def test_manifest_backup_restore_and_remove_meta_cleanup(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
) -> None:
    vault = tmp_path / "bak_vault"
    vault.mkdir()
    (vault / "doc.txt").write_text("keep", encoding="utf-8")

    init = UninitializedDir(vault).init_and_lock("Bak!1", kdf_strategy=fast_kdf)
    bak = manifest_backup_path(vault)
    assert bak.is_file()

    # Corrupt primary manifest -> read_manifest hints about backup
    manifest_path(vault).write_text("{corrupt", encoding="utf-8")
    with pytest.raises(FormatError, match=r"backup manifest exists"):
        read_manifest(vault)

    # Restore from backup -> decrypt with remove_meta cleans both primary and backup
    restored = restore_manifest_from_backup(vault)
    assert restored.vault_id == init.vault.manifest.vault_id
    locked = inspect_vault(vault)
    assert isinstance(locked, LockedVault)
    with locked.authenticate(PasswordCredential("Bak!1")) as auth:
        auth.decrypt_in_place(remove_meta=True)
    assert not manifest_path(vault).exists()
    assert not bak.exists()
    assert (vault / "doc.txt").read_text(encoding="utf-8") == "keep"


def test_recovery_key_saved_before_mid_encryption_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Even if encryption fails mid-way, the recovery sheet is already written and printed."""
    vault = tmp_path / "fail_init"
    vault.mkdir()
    (vault / "file.txt").write_text("payload", encoding="utf-8")
    rec_out = tmp_path / "safe_dir" / "recovery.txt"

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise OSError("simulated ENOSPC mid-encrypt")

    monkeypatch.setattr("privvault.state.encrypt_file_in_place", _boom)
    rc = main(
        [
            "encrypt",
            str(vault),
            "--password",
            "Crash!1",
            "--recovery-out",
            str(rec_out),
            "--sequential",
        ]
    )
    assert rc != 0
    assert rec_out.is_file()
    out = capsys.readouterr().out
    assert "FAILOVER RECOVERY KEY" in out


def test_ansi_sanitization_strict_vault_id_kdf_caps_and_depth_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from privvault.strategies.kdf import (
        MAX_ARGON2_MEMORY_COST,
        MAX_ARGON2_PARALLELISM,
        MAX_ARGON2_TIME_COST,
    )

    # Tightened Argon2id DoS caps
    assert MAX_ARGON2_MEMORY_COST == 1024 * 1024
    assert MAX_ARGON2_TIME_COST == 20
    assert MAX_ARGON2_PARALLELISM == 16

    # ANSI & OSC 52 escape sanitization
    dirty = "safe\x1b[31mRED\x1b[0m\x1b]52;c;cHdu\x07\x00end"
    cleaned = sanitize_terminal_text(dirty)
    assert "\x1b" not in cleaned
    assert "\x07" not in cleaned
    assert "\x00" not in cleaned
    assert cleaned == "safeRED?end"

    # Strict hex vault_id rejects ANSI-injected vault_id
    vault = tmp_path / "bad_id"
    vault.mkdir()
    manifest_path(vault).write_text(
        '{"version":2,"vault_id":"\\u001b]52;c;evil\\u0007","state":"locked",'
        '"naming_mode":"obfuscated","chunk_size":65536,"slots":{},"hmac_sha256":""}',
        encoding="utf-8",
    )
    with pytest.raises(FormatError, match="vault_id"):
        read_manifest(vault)

    # Deep-tree depth guard
    deep = tmp_path / "deep_vault"
    nested = deep / "a" / "b" / "c" / "d"
    nested.mkdir(parents=True)
    (nested / "x.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr("privvault.path_safety.MAX_VAULT_DEPTH", 2)
    with pytest.raises(PathSafetyError, match="nesting depth"):
        list(walk_vault_regular_files(deep))

    # open_no_follow rejects symlinks
    target = tmp_path / "real.txt"
    target.write_text("real", encoding="utf-8")
    link = tmp_path / "sym.txt"
    try:
        link.symlink_to(target)
    except OSError:
        return
    with pytest.raises(PathSafetyError, match="symlink"):
        open_no_follow(link)


def test_tree_digest_not_bypassed_by_dummy_file_and_staged_rekey_crash_safe(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dropping a dummy file cannot bypass tree_digest; mid-rekey failure leaves vault intact."""
    vault = tmp_path / "hard_vault"
    vault.mkdir()
    (vault / "a.txt").write_text("alpha", encoding="utf-8")
    (vault / "b.txt").write_text("beta", encoding="utf-8")

    init = UninitializedDir(vault).init_and_lock("Old!1", kdf_strategy=fast_kdf)

    # 1. Two-phase staged rekey crash safety: fail on 2nd file -> all originals remain intact
    from privvault.file_format import rekey_encrypted_file as orig_rekey

    calls = 0

    def _fail_second(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated ENOSPC on second file")
        return orig_rekey(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("privvault.state.rekey_encrypted_file", _fail_second)
    with (
        init.vault.authenticate(PasswordCredential("Old!1")) as auth,
        pytest.raises(OSError, match="simulated ENOSPC"),
    ):
        auth.rekey_password("New!2", kdf_strategy=fast_kdf)
    monkeypatch.setattr("privvault.state.rekey_encrypted_file", orig_rekey)

    # Vault must still verify cleanly under Old!1 with zero leftover staged temp files
    with init.vault.authenticate(PasswordCredential("Old!1")) as auth:
        auth.verify_all()

    # 2. Deleted primary manifest with backup present is detected and restorable via CLI
    from privvault.state import get_vault_status

    manifest_path(vault).unlink()
    st_missing = get_vault_status(vault)
    assert not st_missing.manifest_valid
    assert st_missing.manifest_error is not None
    assert "backup" in st_missing.manifest_error
    with pytest.raises(FormatError, match="backup"):
        inspect_vault(vault)
    assert main(["recover", str(vault), "--restore-backup", "--quiet"]) == 0
    assert manifest_path(vault).is_file()

    # 3. Tree digest cannot be bypassed by deleting a .pvf AND adding a dummy plaintext file
    pvfs = sorted(walk_vault_regular_files(vault))
    pvfs[0].unlink()
    (vault / "decoy.txt").write_text("decoy", encoding="utf-8")
    locked = inspect_vault(vault)
    assert isinstance(locked, LockedVault)
    with (
        locked.authenticate(PasswordCredential("Old!1")) as auth,
        pytest.raises(IntegrityError, match="tree digest mismatch"),
    ):
        auth.decrypt_in_place()


def test_open_no_follow_posix_branches_and_unlocked_rekey_leftover_pvf(
    tmp_path: Path,
    fast_kdf: Argon2idStrategy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise POSIX O_NOFOLLOW branches on all OSes and unlocked-rekey leftover .pvf guard."""
    import errno as _errno

    orig_open = os.open
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello")

    # Simulate POSIX O_NOFOLLOW support
    monkeypatch.setattr(os, "O_NOFOLLOW", 0x20000, raising=False)
    monkeypatch.setattr(_errno, "ELOOP", 40, raising=False)

    with pytest.raises(ValueError, match="Unsupported mode"):
        open_no_follow(sample, "wb")

    def _raise_eloop(*_args: object, **_kwargs: object) -> int:
        raise OSError(40, "Too many levels of symbolic links")

    monkeypatch.setattr(os, "open", _raise_eloop)
    with pytest.raises(PathSafetyError, match="Refusing to follow symlink"):
        open_no_follow(sample, "rb")

    opened_flags: list[int] = []

    def _fake_os_open(path: str, flags: int, mode: int = 0o777) -> int:
        opened_flags.append(flags)
        return orig_open(path, (flags & ~0x20000) | getattr(os, "O_BINARY", 0), mode)

    monkeypatch.setattr(os, "open", _fake_os_open)
    for m in ("rb", "r+b", "a+b"):
        with open_no_follow(sample, m) as fh:
            assert fh is not None
    assert len(opened_flags) == 3
    monkeypatch.undo()

    # UnlockedVault.rekey_password refuses if leftover .pvf files exist
    vault = tmp_path / "leftover_vault"
    vault.mkdir()
    (vault / "doc.txt").write_text("hi", encoding="utf-8")
    init = UninitializedDir(vault).init_and_lock("Pw!1", kdf_strategy=fast_kdf)
    with init.vault.authenticate(PasswordCredential("Pw!1")) as auth:
        unlocked = auth.decrypt_in_place().vault
    assert isinstance(unlocked, UnlockedVault)
    (vault / "orphan.pvf").write_bytes(b"stale")
    with (
        unlocked.authenticate(PasswordCredential("Pw!1")) as auth_u,
        pytest.raises(InvalidStateTransitionError, match="Cannot rekey unlocked vault"),
    ):
        auth_u.rekey_password("Pw!2", kdf_strategy=fast_kdf)
