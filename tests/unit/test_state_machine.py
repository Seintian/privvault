"""Unit tests for the type-state pipeline and illegal transition enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from privvault.errors import InvalidStateTransitionError
from privvault.manifest import manifest_path
from privvault.state import (
    LockedVault,
    PasswordCredential,
    UninitializedDir,
    UnlockedVault,
    VerifiedLockedVault,
    get_vault_status,
    inspect_vault,
)
from privvault.strategies.kdf import Argon2idStrategy


def test_illegal_transitions_on_uninitialized_dir(tmp_path: Path) -> None:
    state = inspect_vault(tmp_path)
    assert isinstance(state, UninitializedDir)

    with pytest.raises(InvalidStateTransitionError):
        state.authenticate(PasswordCredential("pw"))
    with pytest.raises(InvalidStateTransitionError):
        state.encrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        state.decrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        state.verify_all()
    with pytest.raises(InvalidStateTransitionError):
        state.rotate_password()


def test_illegal_transitions_across_full_lifecycle(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    (tmp_path / "doc.txt").write_text("hello", encoding="utf-8")
    uninit = inspect_vault(tmp_path)
    assert isinstance(uninit, UninitializedDir)

    init_res = uninit.init_and_lock("secret", kdf_strategy=fast_kdf)
    locked = init_res.vault
    assert isinstance(locked, LockedVault)
    assert isinstance(inspect_vault(tmp_path), LockedVault)

    # Illegal transitions on unauthenticated LockedVault
    with pytest.raises(InvalidStateTransitionError):
        locked.init_and_lock()
    with pytest.raises(InvalidStateTransitionError):
        locked.encrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        locked.decrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        locked.verify_all()
    with pytest.raises(InvalidStateTransitionError):
        locked.rotate_password()

    # AuthenticatedLockedVault
    with locked.authenticate(PasswordCredential("secret")) as auth_locked:
        with pytest.raises(InvalidStateTransitionError):
            auth_locked.encrypt_in_place()
        with pytest.raises(InvalidStateTransitionError):
            auth_locked.init_and_lock()

        verified = auth_locked.verify_all()
        assert isinstance(verified, VerifiedLockedVault)
        assert verified.summary.files_processed == 1

        unlock_res = auth_locked.decrypt_in_place()
        unlocked = unlock_res.vault
        assert isinstance(unlocked, UnlockedVault)

    # DEK must be zeroized on context exit
    assert auth_locked._dek.is_zeroized

    # Illegal transitions on unauthenticated UnlockedVault
    with pytest.raises(InvalidStateTransitionError):
        unlocked.init_and_lock()
    with pytest.raises(InvalidStateTransitionError):
        unlocked.decrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        unlocked.verify_all()
    with pytest.raises(InvalidStateTransitionError):
        unlocked.encrypt_in_place()
    with pytest.raises(InvalidStateTransitionError):
        unlocked.rotate_password()

    # AuthenticatedUnlockedVault
    with unlocked.authenticate(PasswordCredential("secret")) as auth_unlocked:
        with pytest.raises(InvalidStateTransitionError):
            auth_unlocked.decrypt_in_place()
        with pytest.raises(InvalidStateTransitionError):
            auth_unlocked.verify_all()
        with pytest.raises(InvalidStateTransitionError):
            auth_unlocked.init_and_lock()

        relocked = auth_unlocked.encrypt_in_place()
        assert isinstance(relocked.vault, LockedVault)

    assert auth_unlocked._dek.is_zeroized


def test_vault_status_reports_all_states_without_password(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")

    st0 = get_vault_status(tmp_path)
    assert st0.state == "uninitialized"
    assert st0.plaintext_files == 1
    assert st0.encrypted_files == 0
    assert st0.manifest_valid is True

    init_res = inspect_vault(tmp_path).init_and_lock("pw", kdf_strategy=fast_kdf)  # type: ignore[union-attr]
    st1 = get_vault_status(tmp_path)
    assert st1.state == "locked"
    assert st1.vault_id == init_res.summary.vault_id
    assert st1.naming_mode == "obfuscated"
    assert st1.encrypted_files == 1
    assert st1.plaintext_files == 0
    assert st1.manifest_valid is True

    # Corrupt manifest JSON
    manifest_path(tmp_path).write_text("corrupted!", encoding="utf-8")
    st_bad = get_vault_status(tmp_path)
    assert st_bad.manifest_valid is False
    assert st_bad.manifest_error is not None


def test_state_machine_path_errors_and_unlocked_rotate(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    missing = tmp_path / "does_not_exist"
    with pytest.raises(FileNotFoundError):
        inspect_vault(missing)
    with pytest.raises(FileNotFoundError):
        get_vault_status(missing)

    regular_file = tmp_path / "plain.txt"
    regular_file.write_text("hi", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        inspect_vault(regular_file)
    with pytest.raises(NotADirectoryError):
        get_vault_status(regular_file)

    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    (vault_dir / "file.txt").write_text("data", encoding="utf-8")

    uninit = inspect_vault(vault_dir)
    assert isinstance(uninit, UninitializedDir)
    init_res = uninit.init_and_lock("pw1", kdf_strategy=fast_kdf)

    # Calling init_and_lock on stale UninitializedDir reference after manifest exists
    with pytest.raises(InvalidStateTransitionError, match="already contains"):
        uninit.init_and_lock("pw1", kdf_strategy=fast_kdf)

    # Unsupported credential type
    with pytest.raises(TypeError, match="Unsupported credential"):
        init_res.vault.authenticate("raw-string")  # type: ignore[arg-type]

    # Properties & password rotation on UnlockedVault
    with init_res.vault.authenticate(PasswordCredential("pw1")) as auth_l:
        assert auth_l.root == vault_dir
        assert auth_l.manifest.state == "locked"
        unlocked = auth_l.decrypt_in_place().vault
        assert isinstance(unlocked, UnlockedVault)

    with unlocked.authenticate(PasswordCredential("pw1")) as auth_u:
        assert auth_u.root == vault_dir
        assert auth_u.manifest.state == "unlocked"
        rotated = auth_u.rotate_password("pw2", kdf_strategy=fast_kdf)
        assert isinstance(rotated, UnlockedVault)

    with rotated.authenticate(PasswordCredential("pw2")) as auth_u2:
        lock_res = auth_u2.encrypt_in_place()
        assert isinstance(lock_res.vault, LockedVault)
