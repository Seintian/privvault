"""Type-state pipeline for in-place recursive folder encryption.

Legal lifecycle transitions:
    UninitializedDir
        -> init_and_lock(password) -> InitLockResult(vault=LockedVault, ...)

    LockedVault
        -> authenticate(credential) -> AuthenticatedLockedVault (context manager)
            -> decrypt_in_place() -> UnlockResult(vault=UnlockedVault | UninitializedDir, ...)
            -> verify_all()       -> VerifiedLockedVault
            -> rotate_password()  -> LockedVault

    UnlockedVault
        -> authenticate(credential) -> AuthenticatedUnlockedVault (context manager)
            -> encrypt_in_place() -> LockResult(vault=LockedVault, ...)
            -> rotate_password()  -> UnlockedVault

Any illegal state transition raises `InvalidStateTransitionError`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Literal, NoReturn

from privvault.errors import FormatError, InvalidStateTransitionError
from privvault.file_format import (
    FileOpResult,
    decrypt_file_in_place,
    encrypt_file_in_place,
    verify_encrypted_file,
)
from privvault.manifest import (
    VaultManifest,
    create_manifest,
    generate_dek,
    manifest_path,
    read_manifest,
    unwrap_dek_with_password,
    unwrap_dek_with_recovery_key,
    with_rotated_password,
    with_state,
    write_manifest_atomic,
)
from privvault.path_safety import (
    ENCRYPTED_SUFFIX,
    cleanup_stale_temp_files,
    unlink_file_safe,
    walk_vault_regular_files,
)
from privvault.recovery import generate_recovery_key
from privvault.secret import SecretBytes
from privvault.strategies.cipher import Aes256GcmChunkCipher, CipherStrategy
from privvault.strategies.execution import ExecutionStrategy, ParallelThreadExecutor
from privvault.strategies.kdf import Argon2idStrategy, HkdfRecoveryStrategy
from privvault.strategies.naming import (
    NamingStrategy,
    ObfuscatedNamingStrategy,
    naming_strategy_from_mode,
)

VaultStatusState = Literal["uninitialized", "locked", "unlocked"]


@dataclass(frozen=True)
class PasswordCredential:
    """Credential carrying a user password for Key Slot 1."""

    password: str


@dataclass(frozen=True)
class RecoveryCredential:
    """Credential carrying a formatted failover recovery key for Key Slot 2."""

    recovery_key: str


Credential = PasswordCredential | RecoveryCredential


@dataclass(frozen=True)
class OperationSummary:
    """Aggregate statistics for a recursive vault operation."""

    vault_id: str
    files_processed: int
    files_skipped: int
    total_chunks: int
    total_plaintext_bytes: int
    elapsed_seconds: float = 0.0


@dataclass(frozen=True)
class VaultStatus:
    """Passwordless status report for a vault directory."""

    state: VaultStatusState
    vault_dir: Path
    vault_id: str | None
    naming_mode: str | None
    encrypted_files: int
    plaintext_files: int
    manifest_valid: bool
    manifest_error: str | None = None


@dataclass(frozen=True)
class InitLockResult:
    """Result of initializing and locking an `UninitializedDir`."""

    vault: LockedVault
    recovery_key: str
    summary: OperationSummary


@dataclass(frozen=True)
class LockResult:
    """Result of re-encrypting an `UnlockedVault` into a `LockedVault`."""

    vault: LockedVault
    summary: OperationSummary


@dataclass(frozen=True)
class UnlockResult:
    """Result of decrypting a `LockedVault` in-place."""

    vault: UnlockedVault | UninitializedDir
    summary: OperationSummary


def _unwrap_dek(manifest: VaultManifest, credential: Credential) -> SecretBytes:
    if isinstance(credential, PasswordCredential):
        return unwrap_dek_with_password(manifest, credential.password)
    if isinstance(credential, RecoveryCredential):
        return unwrap_dek_with_recovery_key(manifest, credential.recovery_key)
    raise TypeError(f"Unsupported credential type: {type(credential).__name__}")


def _summarize(
    vault_id: str,
    results: list[FileOpResult],
    files_skipped: int,
    elapsed_seconds: float = 0.0,
) -> OperationSummary:
    return OperationSummary(
        vault_id=vault_id,
        files_processed=len(results),
        files_skipped=files_skipped,
        total_chunks=sum(r.chunk_count for r in results),
        total_plaintext_bytes=sum(r.plaintext_bytes for r in results),
        elapsed_seconds=elapsed_seconds,
    )


def _encrypt_remaining_files(
    root: Path,
    manifest: VaultManifest,
    dek: SecretBytes,
    *,
    cipher: CipherStrategy,
    naming: NamingStrategy,
    executor: ExecutionStrategy,
    started_at: float | None = None,
) -> OperationSummary:
    t0 = started_at if started_at is not None else time.perf_counter()
    all_files = list(walk_vault_regular_files(root))
    to_encrypt: list[Path] = []
    skipped = 0
    for fpath in all_files:
        if naming.is_encrypted_name(fpath.name):
            skipped += 1
        else:
            to_encrypt.append(fpath)

    results = executor.map(
        lambda p: encrypt_file_in_place(p, root, dek, cipher, naming),
        to_encrypt,
    )
    return _summarize(manifest.vault_id, results, skipped, time.perf_counter() - t0)


@dataclass(frozen=True)
class UninitializedDir:
    """Directory without a `.privvault.meta` manifest."""

    root: Path

    def init_and_lock(
        self,
        password: str,
        *,
        naming_strategy: NamingStrategy | None = None,
        cipher_strategy: CipherStrategy | None = None,
        kdf_strategy: Argon2idStrategy | None = None,
        recovery_kdf: HkdfRecoveryStrategy | None = None,
        executor: ExecutionStrategy | None = None,
    ) -> InitLockResult:
        """Initialize `.privvault.meta`, encrypt all files in-place, and transition to LockedVault.

        Crash-safe ordering: writes `.privvault.meta` with `state="unlocked"` first so an
        interrupted run can be safely resumed as an `UnlockedVault`, then atomically flips
        `.privvault.meta` to `state="locked"` once all files are encrypted.
        """
        if manifest_path(self.root).exists():
            raise InvalidStateTransitionError(
                f"Directory already contains a vault manifest: {self.root}"
            )

        naming = naming_strategy or ObfuscatedNamingStrategy()
        cipher = cipher_strategy or Aes256GcmChunkCipher()
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        with generate_dek() as dek:
            recovery_raw, recovery_key = generate_recovery_key()
            with recovery_raw:
                initial_manifest = create_manifest(
                    dek=dek,
                    password=password,
                    recovery_raw=recovery_raw,
                    state="unlocked",
                    naming_mode=naming.mode,
                    chunk_size=cipher.chunk_size,
                    password_kdf=kdf_strategy,
                    recovery_kdf=recovery_kdf,
                )

            cleanup_stale_temp_files(self.root)
            write_manifest_atomic(self.root, initial_manifest)
            summary = _encrypt_remaining_files(
                self.root,
                initial_manifest,
                dek,
                cipher=cipher,
                naming=naming,
                executor=exec_strat,
                started_at=started_at,
            )
            locked_manifest = with_state(initial_manifest, "locked", dek)
            write_manifest_atomic(self.root, locked_manifest)

        return InitLockResult(
            vault=LockedVault(root=self.root, manifest=locked_manifest),
            recovery_key=recovery_key,
            summary=summary,
        )

    def authenticate(self, credential: Credential) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot authenticate an uninitialized directory. Run `encrypt` first."
        )

    def encrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot call `encrypt_in_place` on an uninitialized directory; use `init_and_lock`."
        )

    def decrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot decrypt an uninitialized directory (no `.privvault.meta` found)."
        )

    def verify_all(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot verify an uninitialized directory (no `.privvault.meta` found)."
        )

    def rotate_password(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError("Cannot rotate password on an uninitialized directory.")


@dataclass(frozen=True)
class VerifiedLockedVault:
    """Locked vault whose manifest HMAC and all encrypted files have been verified."""

    root: Path
    manifest: VaultManifest
    summary: OperationSummary


@dataclass(frozen=True)
class LockedVault:
    """Vault whose `.privvault.meta` state is `locked`."""

    root: Path
    manifest: VaultManifest

    def authenticate(self, credential: Credential) -> AuthenticatedLockedVault:
        """Authenticate with password or recovery key to unlock the Master DEK."""
        dek = _unwrap_dek(self.manifest, credential)
        return AuthenticatedLockedVault(root=self.root, manifest=self.manifest, _dek=dek)

    def init_and_lock(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self.root}. Cannot re-initialize."
        )

    def encrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self.root}. Decrypt it before encrypting again."
        )

    def decrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot decrypt a LockedVault before calling `authenticate()`."
        )

    def verify_all(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot verify a LockedVault before calling `authenticate()`."
        )

    def rotate_password(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot rotate password on a LockedVault before calling `authenticate()`."
        )


class AuthenticatedLockedVault:
    """Authenticated locked vault holding the unwrapped Master DEK in `SecretBytes`.

    Use as a context manager (`with locked.authenticate(cred) as auth:`) so the
    Master DEK is automatically zeroized on exit.
    """

    def __init__(self, root: Path, manifest: VaultManifest, _dek: SecretBytes) -> None:
        self._root = root
        self._manifest = manifest
        self._dek = _dek

    @property
    def root(self) -> Path:
        return self._root

    @property
    def manifest(self) -> VaultManifest:
        return self._manifest

    def close(self) -> None:
        """Zeroize the held Master DEK."""
        self._dek.zeroize()

    def __enter__(self) -> AuthenticatedLockedVault:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def decrypt_in_place(
        self,
        *,
        executor: ExecutionStrategy | None = None,
        remove_meta: bool = False,
    ) -> UnlockResult:
        """Verify and decrypt all `.pvf` files in-place, updating or removing `.privvault.meta`."""
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        cleanup_stale_temp_files(self._root)
        all_files = list(walk_vault_regular_files(self._root))
        to_decrypt: list[Path] = []
        skipped = 0
        for fpath in all_files:
            if naming.is_encrypted_name(fpath.name):
                to_decrypt.append(fpath)
            else:
                skipped += 1

        results = exec_strat.map(
            lambda p: decrypt_file_in_place(p, self._root, self._dek, cipher, naming),
            to_decrypt,
        )
        summary = _summarize(
            self._manifest.vault_id, results, skipped, time.perf_counter() - started_at
        )

        if remove_meta:
            unlink_file_safe(manifest_path(self._root), missing_ok=True)
            return UnlockResult(vault=UninitializedDir(root=self._root), summary=summary)

        unlocked_manifest = with_state(self._manifest, "unlocked", self._dek)
        write_manifest_atomic(self._root, unlocked_manifest)
        return UnlockResult(
            vault=UnlockedVault(root=self._root, manifest=unlocked_manifest),
            summary=summary,
        )

    def verify_all(
        self,
        *,
        executor: ExecutionStrategy | None = None,
    ) -> VerifiedLockedVault:
        """Verify manifest HMAC and every `.pvf` file's AEAD tags without modifying disk."""
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        all_files = list(walk_vault_regular_files(self._root))
        to_verify: list[Path] = []
        skipped = 0
        for fpath in all_files:
            if naming.is_encrypted_name(fpath.name):
                to_verify.append(fpath)
            else:
                skipped += 1

        results = exec_strat.map(
            lambda p: verify_encrypted_file(p, self._root, self._dek, cipher),
            to_verify,
        )
        summary = _summarize(
            self._manifest.vault_id, results, skipped, time.perf_counter() - started_at
        )
        return VerifiedLockedVault(root=self._root, manifest=self._manifest, summary=summary)

    def rotate_password(
        self,
        new_password: str,
        *,
        kdf_strategy: Argon2idStrategy | None = None,
    ) -> LockedVault:
        """Rewrap Key Slot 1 with `new_password` in-place without re-encrypting any files."""
        updated = with_rotated_password(
            self._manifest,
            self._dek,
            new_password,
            password_kdf=kdf_strategy,
        )
        write_manifest_atomic(self._root, updated)
        self._manifest = updated
        return LockedVault(root=self._root, manifest=updated)

    def encrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self._root}. Cannot encrypt an already-locked vault."
        )

    def init_and_lock(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self._root}. Cannot re-initialize."
        )


@dataclass(frozen=True)
class UnlockedVault:
    """Vault whose `.privvault.meta` state is `unlocked` (files are plaintext on disk)."""

    root: Path
    manifest: VaultManifest

    def authenticate(self, credential: Credential) -> AuthenticatedUnlockedVault:
        """Authenticate with password or recovery key to unlock the Master DEK."""
        dek = _unwrap_dek(self.manifest, credential)
        return AuthenticatedUnlockedVault(root=self.root, manifest=self.manifest, _dek=dek)

    def init_and_lock(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already initialized (unlocked): {self.root}. "
            "Authenticate and call `encrypt_in_place` to re-lock."
        )

    def encrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot encrypt an UnlockedVault before calling `authenticate()`."
        )

    def decrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already unlocked: {self.root}. Cannot decrypt an unlocked vault."
        )

    def verify_all(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is unlocked: {self.root}. Cannot verify encrypted files on an unlocked vault."
        )

    def rotate_password(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot rotate password on an UnlockedVault before calling `authenticate()`."
        )


class AuthenticatedUnlockedVault:
    """Authenticated unlocked vault holding the unwrapped Master DEK in `SecretBytes`."""

    def __init__(self, root: Path, manifest: VaultManifest, _dek: SecretBytes) -> None:
        self._root = root
        self._manifest = manifest
        self._dek = _dek

    @property
    def root(self) -> Path:
        return self._root

    @property
    def manifest(self) -> VaultManifest:
        return self._manifest

    def close(self) -> None:
        """Zeroize the held Master DEK."""
        self._dek.zeroize()

    def __enter__(self) -> AuthenticatedUnlockedVault:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def encrypt_in_place(
        self,
        *,
        executor: ExecutionStrategy | None = None,
    ) -> LockResult:
        """Encrypt all plaintext files in-place (skipping already-encrypted `.pvf` files)."""
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        cleanup_stale_temp_files(self._root)
        summary = _encrypt_remaining_files(
            self._root,
            self._manifest,
            self._dek,
            cipher=cipher,
            naming=naming,
            executor=exec_strat,
            started_at=started_at,
        )
        locked_manifest = with_state(self._manifest, "locked", self._dek)
        write_manifest_atomic(self._root, locked_manifest)
        self._manifest = locked_manifest
        return LockResult(
            vault=LockedVault(root=self._root, manifest=locked_manifest),
            summary=summary,
        )

    def rotate_password(
        self,
        new_password: str,
        *,
        kdf_strategy: Argon2idStrategy | None = None,
    ) -> UnlockedVault:
        """Rewrap Key Slot 1 with `new_password` in-place."""
        updated = with_rotated_password(
            self._manifest,
            self._dek,
            new_password,
            password_kdf=kdf_strategy,
        )
        write_manifest_atomic(self._root, updated)
        self._manifest = updated
        return UnlockedVault(root=self._root, manifest=updated)

    def decrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already unlocked: {self._root}. Cannot decrypt an unlocked vault."
        )

    def verify_all(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is unlocked: {self._root}. Cannot verify an unlocked vault."
        )

    def init_and_lock(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(f"Vault is already initialized: {self._root}.")


def inspect_vault(folder: str | Path) -> UninitializedDir | LockedVault | UnlockedVault:
    """Inspect `folder` and return its exact typed vault lifecycle state."""
    root = Path(folder)
    if not root.exists():
        raise FileNotFoundError(f"Vault directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Vault path is not a directory: {root}")

    if not manifest_path(root).exists():
        return UninitializedDir(root=root)

    manifest = read_manifest(root)
    if manifest.state == "locked":
        return LockedVault(root=root, manifest=manifest)
    return UnlockedVault(root=root, manifest=manifest)


def get_vault_status(folder: str | Path) -> VaultStatus:
    """Inspect a vault directory and return a passwordless status report."""
    root = Path(folder)
    if not root.exists():
        raise FileNotFoundError(f"Vault directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Vault path is not a directory: {root}")

    all_files = list(walk_vault_regular_files(root))
    encrypted_count = sum(1 for f in all_files if f.name.endswith(ENCRYPTED_SUFFIX))
    plaintext_count = len(all_files) - encrypted_count

    if not manifest_path(root).exists():
        return VaultStatus(
            state="uninitialized",
            vault_dir=root,
            vault_id=None,
            naming_mode=None,
            encrypted_files=encrypted_count,
            plaintext_files=plaintext_count,
            manifest_valid=True,
            manifest_error=None,
        )

    try:
        manifest = read_manifest(root)
    except FormatError as exc:
        return VaultStatus(
            state="locked" if encrypted_count > 0 else "unlocked",
            vault_dir=root,
            vault_id=None,
            naming_mode=None,
            encrypted_files=encrypted_count,
            plaintext_files=plaintext_count,
            manifest_valid=False,
            manifest_error=str(exc),
        )

    return VaultStatus(
        state=manifest.state,
        vault_dir=root,
        vault_id=manifest.vault_id,
        naming_mode=manifest.naming_mode,
        encrypted_files=encrypted_count,
        plaintext_files=plaintext_count,
        manifest_valid=True,
        manifest_error=None,
    )
