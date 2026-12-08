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

import contextlib
import hmac
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Literal, NoReturn, Self

from privvault.errors import FormatError, IntegrityError, InvalidStateTransitionError
from privvault.file_format import (
    FileOpResult,
    compute_vault_tree_digest,
    decrypt_file_in_place,
    encrypt_file_in_place,
    peek_encrypted_file_metadata,
    rekey_encrypted_file,
    verify_encrypted_file,
)
from privvault.manifest import (
    VaultManifest,
    create_manifest,
    generate_dek,
    manifest_backup_path,
    manifest_path,
    read_manifest,
    unwrap_dek_with_password,
    unwrap_dek_with_recovery_key,
    with_rotated_password,
    with_rotated_recovery_key,
    with_state,
    write_manifest_atomic,
)
from privvault.path_safety import (
    ENCRYPTED_SUFFIX,
    TEMP_FILE_PREFIX,
    assert_safe_vault_target,
    fsync_dir_safe,
    replace_file_safe,
    secure_unlink_file,
    unlink_file_safe,
    vault_lock,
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
ProgressCallback = Callable[[int, int, Path], None]


@dataclass(frozen=True, slots=True)
class PasswordCredential:
    """Credential carrying a user password for Key Slot 1."""

    password: str


@dataclass(frozen=True, slots=True)
class RecoveryCredential:
    """Credential carrying a formatted failover recovery key for Key Slot 2."""

    recovery_key: str


Credential = PasswordCredential | RecoveryCredential


@dataclass(frozen=True, slots=True)
class OperationSummary:
    """Aggregate statistics for a recursive vault operation."""

    vault_id: str
    files_processed: int
    files_skipped: int
    total_chunks: int
    total_plaintext_bytes: int
    elapsed_seconds: float = 0.0


@dataclass(frozen=True, slots=True)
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


@dataclass(frozen=True, slots=True)
class InitLockResult:
    """Result of initializing and locking an `UninitializedDir`."""

    vault: LockedVault
    recovery_key: str
    summary: OperationSummary


@dataclass(frozen=True, slots=True)
class LockResult:
    """Result of re-encrypting an `UnlockedVault` into a `LockedVault`."""

    vault: LockedVault
    summary: OperationSummary


@dataclass(frozen=True, slots=True)
class UnlockResult:
    """Result of decrypting a `LockedVault` in-place."""

    vault: UnlockedVault | UninitializedDir
    summary: OperationSummary


@dataclass(frozen=True, slots=True)
class RecoveryRotationResult:
    """Result of rotating Key Slot 2 (recovery key) in-place."""

    vault: LockedVault | UnlockedVault
    recovery_key: str


@dataclass(frozen=True, slots=True)
class RekeyResult:
    """Result of rotating the Master DEK, password, recovery key, and re-encrypting files."""

    vault: LockedVault | UnlockedVault
    recovery_key: str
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


def _fsync_touched_dirs(results: list[FileOpResult]) -> None:
    """Best-effort fsync of every unique parent directory modified during a batch operation."""
    touched = {r.target_path.parent for r in results}
    for parent in touched:
        fsync_dir_safe(parent)


def _safe_file_size(path: Path) -> int:
    """Best-effort file size lookup for Longest-Processing-Time (LPT) farm scheduling."""
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _run_with_progress(
    executor: ExecutionStrategy,
    worker: Callable[[Path], FileOpResult],
    items: list[Path],
    on_progress: ProgressCallback | None,
) -> list[FileOpResult]:
    if on_progress is None:
        return executor.map(worker, items, cost_fn=_safe_file_size)

    total = len(items)
    completed = 0
    lock = threading.Lock()

    def _wrapped(path: Path) -> FileOpResult:
        nonlocal completed
        res = worker(path)
        with lock:
            completed += 1
            on_progress(completed, total, path)
        return res

    return executor.map(_wrapped, items, cost_fn=_safe_file_size)


def _encrypt_remaining_files(
    root: Path,
    manifest: VaultManifest,
    dek: SecretBytes,
    *,
    cipher: CipherStrategy,
    naming: NamingStrategy,
    executor: ExecutionStrategy,
    started_at: float | None = None,
    cleanup_temps: bool = True,
    on_progress: ProgressCallback | None = None,
    precollected_files: list[Path] | None = None,
    shred: bool = False,
) -> OperationSummary:
    t0 = started_at if started_at is not None else time.perf_counter()
    root_resolved = root.resolve()
    all_files = (
        precollected_files
        if precollected_files is not None
        else list(walk_vault_regular_files(root, cleanup_temps=cleanup_temps))
    )
    existing_enc_by_dir: dict[Path, list[Path]] = {}
    plaintext_candidates: list[Path] = []
    skipped = 0
    for fpath in all_files:
        if naming.is_encrypted_name(fpath.name):
            existing_enc_by_dir.setdefault(fpath.parent, []).append(fpath)
            skipped += 1
        else:
            plaintext_candidates.append(fpath)

    # Crash-resume deduplication: if a prior run placed a `.pvf` file and crashed before
    # unlinking the plaintext source, verify the existing `.pvf` and unlink the leftover
    # plaintext instead of creating a duplicate `.pvf` with the same original filename.
    to_encrypt: list[Path] = []
    if existing_enc_by_dir:
        meta_index: dict[Path, dict[str, Path]] = {}
        for parent, enc_files in existing_enc_by_dir.items():
            by_name: dict[str, Path] = {}
            for enc_path in enc_files:
                meta = peek_encrypted_file_metadata(
                    enc_path, root, dek, root_resolved=root_resolved
                )
                if meta is not None:
                    by_name[meta.name] = enc_path
            meta_index[parent] = by_name

        for fpath in plaintext_candidates:
            sibling_enc = meta_index.get(fpath.parent, {}).get(fpath.name)
            if sibling_enc is not None:
                try:
                    verify_encrypted_file(
                        sibling_enc, root, dek, cipher, root_resolved=root_resolved
                    )
                except Exception:
                    to_encrypt.append(fpath)
                else:
                    secure_unlink_file(fpath, shred=shred, missing_ok=True)
                    skipped += 1
                    continue
            to_encrypt.append(fpath)
    else:
        to_encrypt = plaintext_candidates

    results = _run_with_progress(
        executor,
        lambda p: encrypt_file_in_place(
            p, root, dek, cipher, naming, root_resolved=root_resolved, shred=shred
        ),
        to_encrypt,
        on_progress,
    )
    _fsync_touched_dirs(results)
    return _summarize(manifest.vault_id, results, skipped, time.perf_counter() - t0)


@dataclass(frozen=True, slots=True)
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
        on_progress: ProgressCallback | None = None,
        on_recovery_key_created: Callable[[str, str], None] | None = None,
        shred: bool = False,
        force: bool = False,
    ) -> InitLockResult:
        """Initialize `.privvault.meta`, encrypt all files in-place, and transition to LockedVault.

        Crash-safe ordering: writes `.privvault.meta` with `state="unlocked"` first, invokes
        `on_recovery_key_created(vault_id, recovery_key)` immediately so the recovery key is
        never lost on mid-encryption failure, then atomically flips `.privvault.meta` to
        `state="locked"` with the authenticated `tree_digest` once all files are encrypted.
        """
        assert_safe_vault_target(self.root, force=force)
        if manifest_path(self.root).exists():
            raise InvalidStateTransitionError(
                f"Directory already contains a vault manifest: {self.root}"
            )

        naming = naming_strategy or ObfuscatedNamingStrategy()
        cipher = cipher_strategy or Aes256GcmChunkCipher()
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        with vault_lock(self.root):
            # Single-pass scan & stale temp cleanup; reject pre-existing `.pvf` files before
            # writing `.privvault.meta` so they are never silently skipped and later fail verify.
            all_files = list(walk_vault_regular_files(self.root, cleanup_temps=True))
            existing_pvf = [p for p in all_files if naming.is_encrypted_name(p.name)]
            if existing_pvf:
                sample = existing_pvf[0].name
                raise FormatError(
                    f"Uninitialized directory already contains {len(existing_pvf)} "
                    f"'{ENCRYPTED_SUFFIX}' file(s) (e.g. '{sample}'). "
                    "Remove or rename them before initializing a new vault."
                )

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

                write_manifest_atomic(self.root, initial_manifest)
                if on_recovery_key_created is not None:
                    on_recovery_key_created(initial_manifest.vault_id, recovery_key)
                summary = _encrypt_remaining_files(
                    self.root,
                    initial_manifest,
                    dek,
                    cipher=cipher,
                    naming=naming,
                    executor=exec_strat,
                    started_at=started_at,
                    cleanup_temps=False,
                    on_progress=on_progress,
                    precollected_files=all_files,
                    shred=shred,
                )
                locked_pvfs = [
                    p
                    for p in walk_vault_regular_files(self.root)
                    if naming.is_encrypted_name(p.name)
                ]
                digest = compute_vault_tree_digest(self.root, locked_pvfs)
                locked_manifest = with_state(initial_manifest, "locked", dek, tree_digest=digest)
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

    def rotate_recovery_key(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot rotate recovery key on an uninitialized directory."
        )


@dataclass(frozen=True, slots=True)
class VerifiedLockedVault:
    """Locked vault whose manifest HMAC and all encrypted files have been verified."""

    root: Path
    manifest: VaultManifest
    summary: OperationSummary


@dataclass(frozen=True, slots=True)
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

    def rotate_recovery_key(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot rotate recovery key on a LockedVault before calling `authenticate()`."
        )


class _AuthenticatedVaultBase:
    """Shared lifecycle and zeroization management for authenticated vault handles."""

    __slots__ = ("_consumed", "_dek", "_manifest", "_root")

    def __init__(self, root: Path, manifest: VaultManifest, _dek: SecretBytes) -> None:
        self._root = root
        self._manifest = manifest
        self._dek = _dek
        self._consumed = False

    @property
    def root(self) -> Path:
        return self._root

    @property
    def manifest(self) -> VaultManifest:
        return self._manifest

    def _require_active(self, action: str) -> None:
        if self._consumed or self._dek.is_zeroized:
            raise InvalidStateTransitionError(
                f"Cannot call `{action}`: authenticated vault session has already been "
                "closed or transitioned to a new state."
            )

    def close(self) -> None:
        """Zeroize the held Master DEK and invalidate this session."""
        self._consumed = True
        self._dek.zeroize()

    def __enter__(self) -> Self:
        self._require_active("__enter__")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


class AuthenticatedLockedVault(_AuthenticatedVaultBase):
    """Authenticated locked vault holding the unwrapped Master DEK in `SecretBytes`.

    Use as a context manager (`with locked.authenticate(cred) as auth:`) so the
    Master DEK is automatically zeroized on exit.
    """

    def decrypt_in_place(
        self,
        *,
        executor: ExecutionStrategy | None = None,
        remove_meta: bool = False,
        on_progress: ProgressCallback | None = None,
        force: bool = False,
    ) -> UnlockResult:
        """Verify and decrypt all `.pvf` files in-place, updating or removing `.privvault.meta`."""
        self._require_active("decrypt_in_place")
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()
        root_resolved = self._root.resolve()

        with vault_lock(self._root):
            all_files = list(walk_vault_regular_files(self._root, cleanup_temps=True))
            to_decrypt: list[Path] = []
            skipped = 0
            for fpath in all_files:
                if naming.is_encrypted_name(fpath.name):
                    to_decrypt.append(fpath)
                else:
                    skipped += 1

            # Pre-flight cross-platform case-insensitive collision check before mutating disk.
            seen_targets: dict[tuple[Path, str], str] = {}
            for enc_path in to_decrypt:
                meta = peek_encrypted_file_metadata(
                    enc_path, self._root, self._dek, root_resolved=root_resolved
                )
                if meta is not None:
                    restored = naming.resolve_decrypted_name(enc_path.name, meta.name)
                    key = (enc_path.parent, restored.casefold())
                    prev = seen_targets.get(key)
                    if prev is not None:
                        raise FileExistsError(
                            f"Case-insensitive filename collision detected in '{enc_path.parent}': "
                            f"{prev!r} vs {restored!r}. Decrypt aborted before modifying files."
                        )
                    seen_targets[key] = restored

            # Whole-vault integrity check against silent file deletion/injection/rollback.
            # Enforced strictly unless `force=True` (e.g., resuming an interrupted decrypt).
            if self._manifest.tree_digest is not None and not force:
                actual_digest = compute_vault_tree_digest(
                    self._root, to_decrypt, root_resolved=root_resolved
                )
                if not hmac.compare_digest(actual_digest, self._manifest.tree_digest):
                    raise IntegrityError(
                        "Vault tree digest mismatch: one or more encrypted files may have been "
                        "deleted, added, or rolled back outside privvault "
                        "(pass --force only if resuming an interrupted decrypt)."
                    )

            results = _run_with_progress(
                exec_strat,
                lambda p: decrypt_file_in_place(
                    p, self._root, self._dek, cipher, naming, root_resolved=root_resolved
                ),
                to_decrypt,
                on_progress,
            )
            _fsync_touched_dirs(results)
            summary = _summarize(
                self._manifest.vault_id, results, skipped, time.perf_counter() - started_at
            )

            if remove_meta:
                unlink_file_safe(manifest_path(self._root), missing_ok=True)
                unlink_file_safe(manifest_backup_path(self._root), missing_ok=True)
                fsync_dir_safe(self._root)
                self.close()
                return UnlockResult(vault=UninitializedDir(root=self._root), summary=summary)

            unlocked_manifest = with_state(self._manifest, "unlocked", self._dek)
            write_manifest_atomic(self._root, unlocked_manifest)
            self._manifest = unlocked_manifest
            self.close()
            return UnlockResult(
                vault=UnlockedVault(root=self._root, manifest=unlocked_manifest),
                summary=summary,
            )

    def verify_all(
        self,
        *,
        executor: ExecutionStrategy | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> VerifiedLockedVault:
        """Verify manifest HMAC and every `.pvf` file's AEAD tags without modifying disk."""
        self._require_active("verify_all")
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()
        root_resolved = self._root.resolve()

        all_files = list(walk_vault_regular_files(self._root))
        to_verify: list[Path] = []
        skipped = 0
        for fpath in all_files:
            if naming.is_encrypted_name(fpath.name):
                to_verify.append(fpath)
            else:
                skipped += 1

        results = _run_with_progress(
            exec_strat,
            lambda p: verify_encrypted_file(
                p, self._root, self._dek, cipher, root_resolved=root_resolved
            ),
            to_verify,
            on_progress,
        )
        if self._manifest.tree_digest is not None:
            actual_digest = compute_vault_tree_digest(
                self._root, to_verify, root_resolved=root_resolved
            )
            if not hmac.compare_digest(actual_digest, self._manifest.tree_digest):
                raise IntegrityError(
                    "Vault tree digest mismatch: one or more encrypted files may have been "
                    "deleted, added, or rolled back outside privvault."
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
        self._require_active("rotate_password")
        with vault_lock(self._root):
            updated = with_rotated_password(
                self._manifest,
                self._dek,
                new_password,
                password_kdf=kdf_strategy,
            )
            write_manifest_atomic(self._root, updated)
            self._manifest = updated
        return LockedVault(root=self._root, manifest=updated)

    def rekey_password(
        self,
        new_password: str,
        *,
        kdf_strategy: Argon2idStrategy | None = None,
        recovery_kdf: HkdfRecoveryStrategy | None = None,
        executor: ExecutionStrategy | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> RekeyResult:
        """Rotate Master DEK, password, and recovery key, re-encrypting all `.pvf` files in-place.

        Streams each `.pvf` file directly from the old DEK to a brand-new 256-bit DEK
        in RAM without writing plaintext to disk, revoking any previously exfiltrated DEK.
        """
        self._require_active("rekey_password")
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()
        root_resolved = self._root.resolve()

        with vault_lock(self._root):
            all_files = list(walk_vault_regular_files(self._root, cleanup_temps=True))
            to_rekey = [p for p in all_files if naming.is_encrypted_name(p.name)]
            skipped = len(all_files) - len(to_rekey)

            with generate_dek() as new_dek:
                recovery_raw, new_recovery_key = generate_recovery_key()
                with recovery_raw:
                    new_manifest = create_manifest(
                        dek=new_dek,
                        password=new_password,
                        recovery_raw=recovery_raw,
                        state="locked",
                        naming_mode=self._manifest.naming_mode,
                        chunk_size=self._manifest.chunk_size,
                        password_kdf=kdf_strategy,
                        recovery_kdf=recovery_kdf,
                        vault_id=self._manifest.vault_id,
                    )

                # Two-phase staged rekey: stream every `.pvf` to a sibling temp file first so
                # any mid-operation failure (ENOSPC/EIO/KeyboardInterrupt) leaves all original
                # `.pvf` files 100% intact under `old_dek` with zero partial-key corruption.
                staged_pairs: list[tuple[Path, Path]] = [
                    (p, p.parent / f"{TEMP_FILE_PREFIX}rekey.{os.urandom(8).hex()}")
                    for p in to_rekey
                ]
                staged_by_src = dict(staged_pairs)
                try:
                    results = _run_with_progress(
                        exec_strat,
                        lambda p: rekey_encrypted_file(
                            p,
                            self._root,
                            self._dek,
                            new_dek,
                            cipher,
                            root_resolved=root_resolved,
                            staged_target=staged_by_src[p],
                        ),
                        to_rekey,
                        on_progress,
                    )
                    # Phase 2: all files rekeyed cleanly; atomically swap staged files in-place.
                    for orig_path, staged_path in staged_pairs:
                        replace_file_safe(staged_path, orig_path)
                    _fsync_touched_dirs(results)
                    new_digest = compute_vault_tree_digest(
                        self._root, to_rekey, root_resolved=root_resolved
                    )
                    new_manifest = with_state(
                        new_manifest, "locked", new_dek, tree_digest=new_digest
                    )
                    write_manifest_atomic(self._root, new_manifest)
                    self._manifest = new_manifest
                    self.close()
                except BaseException:
                    for _orig, staged_path in staged_pairs:
                        with contextlib.suppress(OSError):
                            unlink_file_safe(staged_path, missing_ok=True)
                    raise

            summary = _summarize(
                new_manifest.vault_id, results, skipped, time.perf_counter() - started_at
            )
            return RekeyResult(
                vault=LockedVault(root=self._root, manifest=new_manifest),
                recovery_key=new_recovery_key,
                summary=summary,
            )

    def rotate_recovery_key(
        self,
        *,
        recovery_kdf: HkdfRecoveryStrategy | None = None,
    ) -> RecoveryRotationResult:
        """Rewrap Key Slot 2 with a fresh 256-bit recovery key without re-encrypting any files."""
        self._require_active("rotate_recovery_key")
        with vault_lock(self._root):
            recovery_raw, recovery_key = generate_recovery_key()
            with recovery_raw:
                updated = with_rotated_recovery_key(
                    self._manifest,
                    self._dek,
                    recovery_raw,
                    recovery_kdf=recovery_kdf,
                )
            write_manifest_atomic(self._root, updated)
            self._manifest = updated
        return RecoveryRotationResult(
            vault=LockedVault(root=self._root, manifest=updated),
            recovery_key=recovery_key,
        )

    def encrypt_in_place(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self._root}. Cannot encrypt an already-locked vault."
        )

    def init_and_lock(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            f"Vault is already locked: {self._root}. Cannot re-initialize."
        )


@dataclass(frozen=True, slots=True)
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

    def rotate_recovery_key(self, *args: object, **kwargs: object) -> NoReturn:
        raise InvalidStateTransitionError(
            "Cannot rotate recovery key on an UnlockedVault before calling `authenticate()`."
        )


class AuthenticatedUnlockedVault(_AuthenticatedVaultBase):
    """Authenticated unlocked vault holding the unwrapped Master DEK in `SecretBytes`."""

    def encrypt_in_place(
        self,
        *,
        executor: ExecutionStrategy | None = None,
        on_progress: ProgressCallback | None = None,
        shred: bool = False,
        force: bool = False,
    ) -> LockResult:
        """Encrypt all plaintext files in-place (skipping already-encrypted `.pvf` files)."""
        self._require_active("encrypt_in_place")
        assert_safe_vault_target(self._root, force=force)
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        cipher = Aes256GcmChunkCipher(chunk_size=self._manifest.chunk_size)
        exec_strat = executor or ParallelThreadExecutor()
        started_at = time.perf_counter()

        with vault_lock(self._root):
            summary = _encrypt_remaining_files(
                self._root,
                self._manifest,
                self._dek,
                cipher=cipher,
                naming=naming,
                executor=exec_strat,
                started_at=started_at,
                cleanup_temps=True,
                on_progress=on_progress,
                shred=shred,
            )
            locked_pvfs = [
                p for p in walk_vault_regular_files(self._root) if naming.is_encrypted_name(p.name)
            ]
            digest = compute_vault_tree_digest(self._root, locked_pvfs)
            locked_manifest = with_state(self._manifest, "locked", self._dek, tree_digest=digest)
            write_manifest_atomic(self._root, locked_manifest)
            self._manifest = locked_manifest
            self.close()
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
        self._require_active("rotate_password")
        with vault_lock(self._root):
            updated = with_rotated_password(
                self._manifest,
                self._dek,
                new_password,
                password_kdf=kdf_strategy,
            )
            write_manifest_atomic(self._root, updated)
            self._manifest = updated
        return UnlockedVault(root=self._root, manifest=updated)

    def rekey_password(
        self,
        new_password: str,
        *,
        kdf_strategy: Argon2idStrategy | None = None,
        recovery_kdf: HkdfRecoveryStrategy | None = None,
        executor: ExecutionStrategy | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> RekeyResult:
        """Rotate Master DEK, password, and recovery key on an unlocked vault."""
        self._require_active("rekey_password")
        naming = naming_strategy_from_mode(self._manifest.naming_mode)
        started_at = time.perf_counter()
        with vault_lock(self._root):
            leftover_pvf = [
                p for p in walk_vault_regular_files(self._root) if naming.is_encrypted_name(p.name)
            ]
            if leftover_pvf:
                raise InvalidStateTransitionError(
                    f"Cannot rekey unlocked vault while {len(leftover_pvf)} encrypted '.pvf' "
                    "file(s) remain from an interrupted operation. Finish locking or decrypting "
                    "first."
                )
            with generate_dek() as new_dek:
                recovery_raw, new_recovery_key = generate_recovery_key()
                with recovery_raw:
                    new_manifest = create_manifest(
                        dek=new_dek,
                        password=new_password,
                        recovery_raw=recovery_raw,
                        state="unlocked",
                        naming_mode=self._manifest.naming_mode,
                        chunk_size=self._manifest.chunk_size,
                        password_kdf=kdf_strategy,
                        recovery_kdf=recovery_kdf,
                        vault_id=self._manifest.vault_id,
                    )
                write_manifest_atomic(self._root, new_manifest)
                self._manifest = new_manifest
                self.close()
            summary = _summarize(new_manifest.vault_id, [], 0, time.perf_counter() - started_at)
            return RekeyResult(
                vault=UnlockedVault(root=self._root, manifest=new_manifest),
                recovery_key=new_recovery_key,
                summary=summary,
            )

    def rotate_recovery_key(
        self,
        *,
        recovery_kdf: HkdfRecoveryStrategy | None = None,
    ) -> RecoveryRotationResult:
        """Rewrap Key Slot 2 with a fresh 256-bit recovery key in-place."""
        self._require_active("rotate_recovery_key")
        with vault_lock(self._root):
            recovery_raw, recovery_key = generate_recovery_key()
            with recovery_raw:
                updated = with_rotated_recovery_key(
                    self._manifest,
                    self._dek,
                    recovery_raw,
                    recovery_kdf=recovery_kdf,
                )
            write_manifest_atomic(self._root, updated)
            self._manifest = updated
        return RecoveryRotationResult(
            vault=UnlockedVault(root=self._root, manifest=updated),
            recovery_key=recovery_key,
        )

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
        if manifest_backup_path(root).exists():
            raise FormatError(
                f"Primary vault manifest '{manifest_path(root).name}' is missing, but backup "
                f"'{manifest_backup_path(root).name}' exists. Restore the backup manifest "
                "(e.g. `privvault recover <folder> --restore-backup`) before continuing."
            )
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
    encrypted_count = sum(
        1
        for f in all_files
        if f.name.endswith(ENCRYPTED_SUFFIX) and len(f.name) > len(ENCRYPTED_SUFFIX)
    )
    plaintext_count = len(all_files) - encrypted_count

    if not manifest_path(root).exists():
        if manifest_backup_path(root).exists():
            return VaultStatus(
                state="locked" if encrypted_count > 0 else "unlocked",
                vault_dir=root,
                vault_id=None,
                naming_mode=None,
                encrypted_files=encrypted_count,
                plaintext_files=plaintext_count,
                manifest_valid=False,
                manifest_error=(
                    f"Primary manifest '{manifest_path(root).name}' is missing, "
                    f"but backup '{manifest_backup_path(root).name}' exists."
                ),
            )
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
