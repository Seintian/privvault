"""Integration tests for in-place recursive folder encryption, tamper detection, and recovery."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from privvault.errors import AuthenticationError, IntegrityError
from privvault.manifest import manifest_path, with_state, write_manifest_atomic
from privvault.path_safety import ENCRYPTED_SUFFIX, TEMP_FILE_PREFIX, walk_vault_regular_files
from privvault.state import (
    LockedVault,
    PasswordCredential,
    RecoveryCredential,
    UninitializedDir,
    UnlockedVault,
    inspect_vault,
)
from privvault.strategies import (
    Argon2idStrategy,
    ObfuscatedNamingStrategy,
    ParallelThreadExecutor,
    SequentialExecutor,
    SuffixNamingStrategy,
)


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for fpath in walk_vault_regular_files(root):
        snap[fpath.relative_to(root).as_posix()] = fpath.read_bytes()
    return snap


def _hash_encrypted_files(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for fpath in walk_vault_regular_files(root):
        if fpath.name.endswith(ENCRYPTED_SUFFIX):
            rel = fpath.relative_to(root).as_posix()
            hashes[rel] = hashlib.sha256(fpath.read_bytes()).hexdigest()
    return hashes


@pytest.mark.parametrize(
    ("naming_cls", "executor_cls"),
    [
        (ObfuscatedNamingStrategy, ParallelThreadExecutor),
        (ObfuscatedNamingStrategy, SequentialExecutor),
        (SuffixNamingStrategy, ParallelThreadExecutor),
        (SuffixNamingStrategy, SequentialExecutor),
    ],
)
def test_inplace_recursive_encrypt_verify_decrypt_roundtrip(
    sample_tree: tuple[Path, dict[str, bytes]],
    fast_kdf: Argon2idStrategy,
    naming_cls: type[ObfuscatedNamingStrategy] | type[SuffixNamingStrategy],
    executor_cls: type[ParallelThreadExecutor] | type[SequentialExecutor],
) -> None:
    root, expected = sample_tree
    naming = naming_cls()
    executor = executor_cls()

    uninit = inspect_vault(root)
    assert isinstance(uninit, UninitializedDir)

    init_res = uninit.init_and_lock(
        "MyStrongPass!123",
        naming_strategy=naming,
        kdf_strategy=fast_kdf,
        executor=executor,
    )
    assert init_res.summary.files_processed == len(expected)
    assert init_res.summary.files_skipped == 0
    assert (root / "empty_subdir").is_dir()

    # Every regular file must now be `.pvf`, and zero temp files should exist
    disk_files = list(walk_vault_regular_files(root))
    assert len(disk_files) == len(expected)
    assert all(f.name.endswith(ENCRYPTED_SUFFIX) for f in disk_files)
    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in root.rglob("*"))

    if naming.mode == "obfuscated":
        # Original filenames must not appear anywhere on disk
        names_on_disk = {f.name for f in disk_files}
        for rel in expected:
            assert Path(rel).name not in names_on_disk
            assert f"{Path(rel).name}.pvf" not in names_on_disk
    else:
        for rel in expected:
            assert (root / f"{rel}.pvf").is_file()

    # Verify without modifying disk
    before_verify_hashes = _hash_encrypted_files(root)
    with init_res.vault.authenticate(PasswordCredential("MyStrongPass!123")) as auth:
        verified = auth.verify_all(executor=executor)
        assert verified.summary.files_processed == len(expected)
        assert _hash_encrypted_files(root) == before_verify_hashes

        # Decrypt in-place
        unlock_res = auth.decrypt_in_place(executor=executor)
        assert isinstance(unlock_res.vault, UnlockedVault)
        assert unlock_res.summary.files_processed == len(expected)

    # All original files and empty dirs must match byte-for-byte
    assert (root / "empty_subdir").is_dir()
    assert _snapshot_tree(root) == expected
    assert manifest_path(root).is_file()


def test_password_rotation_does_not_reencrypt_files(
    sample_tree: tuple[Path, dict[str, bytes]],
    fast_kdf: Argon2idStrategy,
) -> None:
    root, expected = sample_tree
    init_res = inspect_vault(root).init_and_lock("pw-v1", kdf_strategy=fast_kdf)  # type: ignore[union-attr]
    hashes_before = _hash_encrypted_files(root)

    with init_res.vault.authenticate(PasswordCredential("pw-v1")) as auth:
        rotated_vault = auth.rotate_password("pw-v2", kdf_strategy=fast_kdf)

    # Encrypted files must be 100% untouched (identical filenames and ciphertext bytes)
    assert _hash_encrypted_files(root) == hashes_before

    with pytest.raises(AuthenticationError):
        rotated_vault.authenticate(PasswordCredential("pw-v1"))

    with rotated_vault.authenticate(PasswordCredential("pw-v2")) as auth2:
        auth2.decrypt_in_place()
    assert _snapshot_tree(root) == expected


def test_recovery_key_failover_decrypt_and_reset_password(
    sample_tree: tuple[Path, dict[str, bytes]],
    fast_kdf: Argon2idStrategy,
) -> None:
    root, expected = sample_tree
    init_res = inspect_vault(root).init_and_lock("forgotten-pw", kdf_strategy=fast_kdf)  # type: ignore[union-attr]
    rec_key = init_res.recovery_key

    # Reset password using recovery key
    with init_res.vault.authenticate(RecoveryCredential(rec_key)) as auth:
        vault_after_reset = auth.rotate_password("brand-new-pw", kdf_strategy=fast_kdf)

    # Verify new password works
    with vault_after_reset.authenticate(PasswordCredential("brand-new-pw")) as auth_pw:
        verified = auth_pw.verify_all()
        assert verified.summary.files_processed == len(expected)

    # Decrypt directly with recovery key and --remove-meta
    with vault_after_reset.authenticate(RecoveryCredential(rec_key)) as auth_rec:
        unlock_res = auth_rec.decrypt_in_place(remove_meta=True)
        assert isinstance(unlock_res.vault, UninitializedDir)

    assert not manifest_path(root).exists()
    assert _snapshot_tree(root) == expected


def test_tamper_and_truncation_abort_without_modifying_files(
    sample_tree: tuple[Path, dict[str, bytes]],
    fast_kdf: Argon2idStrategy,
) -> None:
    root, _ = sample_tree
    init_res = inspect_vault(root).init_and_lock("pw", kdf_strategy=fast_kdf)  # type: ignore[union-attr]
    pvf_files = [f for f in walk_vault_regular_files(root) if f.name.endswith(ENCRYPTED_SUFFIX)]
    target = pvf_files[0]
    original_bytes = target.read_bytes()

    # Flip a byte near the end (inside ciphertext/tag)
    tampered = bytearray(original_bytes)
    tampered[-5] ^= 0xFF
    target.write_bytes(bytes(tampered))

    with init_res.vault.authenticate(PasswordCredential("pw")) as auth:
        with pytest.raises(IntegrityError):
            auth.verify_all(executor=SequentialExecutor())
        with pytest.raises(IntegrityError):
            auth.decrypt_in_place(executor=SequentialExecutor())

    # Tampered `.pvf` must still exist untouched, and zero `.pv.tmp.*` files left behind
    assert target.is_file()
    assert target.read_bytes() == bytes(tampered)
    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in root.rglob("*"))

    # Truncated file
    target.write_bytes(original_bytes[:60])
    with (
        init_res.vault.authenticate(PasswordCredential("pw")) as auth,
        pytest.raises(IntegrityError),
    ):
        auth.verify_all(executor=SequentialExecutor())


def test_crash_resume_idempotency_for_encrypt_and_decrypt(
    sample_tree: tuple[Path, dict[str, bytes]],
    fast_kdf: Argon2idStrategy,
) -> None:
    root, expected = sample_tree
    init_res = inspect_vault(root).init_and_lock(
        "pw",
        naming_strategy=SuffixNamingStrategy(),
        kdf_strategy=fast_kdf,
        executor=SequentialExecutor(),
    )

    # Simulate crash mid-encrypt:
    # Vault manifest is still `unlocked`, some files are already `.pvf`, others are plaintext.
    with init_res.vault.authenticate(PasswordCredential("pw")) as auth:
        # Decrypt just one file manually via decrypt_in_place? Simpler: decrypt all, re-encrypt
        # then simulate partial state by adding a new plaintext file while manifest is `unlocked`.
        unlocked_manifest = with_state(init_res.vault.manifest, "unlocked", auth._dek)
        write_manifest_atomic(root, unlocked_manifest)

    # Add a brand-new plaintext file alongside the already-encrypted `.pvf` files
    extra_content = b"added-before-crash-resume"
    (root / "extra.txt").write_bytes(extra_content)
    expected["extra.txt"] = extra_content

    state = inspect_vault(root)
    assert isinstance(state, UnlockedVault)
    with state.authenticate(PasswordCredential("pw")) as auth_u:
        lock_res = auth_u.encrypt_in_place(executor=SequentialExecutor())
        # Should have encrypted only `extra.txt` and skipped the 5 existing `.pvf` files!
        assert lock_res.summary.files_processed == 1
        assert lock_res.summary.files_skipped == len(expected) - 1

    # Now simulate crash mid-decrypt:
    # Vault manifest is still `locked`, but one file is already decrypted to plaintext.
    (root / "extra.txt.pvf").unlink()
    (root / "extra.txt").write_bytes(extra_content)

    locked_state = inspect_vault(root)
    assert isinstance(locked_state, LockedVault)
    with locked_state.authenticate(PasswordCredential("pw")) as auth_l:
        unlock_res = auth_l.decrypt_in_place(executor=SequentialExecutor())
        # Should have skipped `extra.txt` and decrypted the remaining 5 `.pvf` files!
        assert unlock_res.summary.files_skipped == 1
        assert unlock_res.summary.files_processed == len(expected) - 1

    assert _snapshot_tree(root) == expected
