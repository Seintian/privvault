"""Command-line interface for privvault in-place recursive folder encryption."""

from __future__ import annotations

import argparse
import contextlib
import errno
import getpass
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from privvault import __version__
from privvault.errors import InvalidStateTransitionError, PathSafetyError, PrivVaultError
from privvault.manifest import restore_manifest_from_backup
from privvault.path_safety import (
    assert_safe_vault_target,
    atomic_write_bytes,
    detect_cloud_sync_hazards,
    detect_cow_filesystem,
)
from privvault.recovery import format_recovery_sheet
from privvault.state import (
    Credential,
    LockedVault,
    PasswordCredential,
    ProgressCallback,
    RecoveryCredential,
    UninitializedDir,
    UnlockedVault,
    get_vault_status,
    inspect_vault,
)
from privvault.strategies.execution import (
    ExecutionStrategy,
    ParallelThreadExecutor,
    SequentialExecutor,
)
from privvault.strategies.naming import (
    NamingStrategy,
    ObfuscatedNamingStrategy,
    SuffixNamingStrategy,
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_terminal_text(text: str) -> str:
    """Strip ANSI/OSC escape sequences and C0/C1 control characters before terminal output."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _CTRL_CHAR_RE.sub("?", cleaned)


def _safe(value: object) -> str:
    """Sanitize any display value before printing to terminal stdout/stderr."""
    return sanitize_terminal_text(str(value))


def _read_secret_from_stdin(label: str) -> str:
    line = sys.stdin.readline()
    secret = line.rstrip("\r\n")
    if not secret:
        raise ValueError(f"Empty {label} read from stdin.")
    return secret


def _prompt_new_password(
    *,
    provided: str | None = None,
    from_stdin: bool = False,
    env_var: str = "PRIVVAULT_PASSWORD",
    label: str = "vault password",
) -> str:
    if provided is not None:
        if not provided:
            raise ValueError("Password must not be empty.")
        return provided

    if from_stdin:
        return _read_secret_from_stdin(label)

    env_val = os.environ.get(env_var)
    if env_val:
        return env_val

    pw1 = getpass.getpass(f"Enter {label}: ")
    if not pw1:
        raise ValueError("Password must not be empty.")
    pw2 = getpass.getpass(f"Confirm {label}: ")
    if pw1 != pw2:
        raise ValueError("Passwords do not match.")
    return pw1


def _prompt_password(
    *,
    provided: str | None = None,
    from_stdin: bool = False,
    env_var: str = "PRIVVAULT_PASSWORD",
    prompt: str = "Enter vault password: ",
) -> str:
    if provided is not None:
        return provided
    if from_stdin:
        return _read_secret_from_stdin("vault password")
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    return getpass.getpass(prompt)


def _prompt_recovery_key(
    *,
    provided: str | None = None,
    from_stdin: bool = False,
    env_var: str = "PRIVVAULT_RECOVERY_KEY",
) -> str:
    if provided is not None:
        return provided
    if from_stdin:
        return _read_secret_from_stdin("recovery key").strip()
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    return getpass.getpass("Enter failover recovery key: ").strip()


def _resolve_credential(
    args: argparse.Namespace,
    *,
    prompt_text: str = "Enter vault password: ",
) -> Credential:
    has_pw_arg = getattr(args, "password", None) is not None
    has_pw_stdin = getattr(args, "password_stdin", False)
    has_rec_flag = getattr(args, "use_recovery", False)
    has_rec_arg = getattr(args, "recovery_key", None) is not None
    has_rec_stdin = getattr(args, "recovery_key_stdin", False)

    if has_pw_arg and has_pw_stdin:
        raise ValueError("Cannot specify both --password and --password-stdin.")
    if has_rec_arg and has_rec_stdin:
        raise ValueError("Cannot specify both --recovery-key and --recovery-key-stdin.")
    use_recovery = has_rec_flag or has_rec_arg or has_rec_stdin
    if use_recovery and (has_pw_arg or has_pw_stdin):
        raise ValueError(
            "Cannot combine password flags (--password/--password-stdin) with recovery key flags."
        )

    if use_recovery:
        return RecoveryCredential(
            _prompt_recovery_key(
                provided=getattr(args, "recovery_key", None),
                from_stdin=has_rec_stdin,
            )
        )
    return PasswordCredential(
        _prompt_password(
            provided=getattr(args, "password", None),
            from_stdin=has_pw_stdin,
            prompt=prompt_text,
        )
    )


def _validate_recovery_out_path(rec_path: Path, vault_folder: Path) -> Path:
    if rec_path.exists() and rec_path.is_dir():
        raise ValueError(f"--recovery-out must be a file path, not a directory: {rec_path}")
    resolved_vault = vault_folder.resolve()
    resolved_rec = rec_path.resolve()
    if resolved_rec.is_relative_to(resolved_vault):
        raise PathSafetyError(
            f"Refusing to write recovery sheet inside the vault folder: {rec_path}. "
            "Store it in a separate, offline/safe location."
        )
    if resolved_rec.parent == resolved_vault.parent:
        print(
            f"Warning: '{_safe(rec_path)}' is directly next to the vault folder; "
            "consider moving it to a separate offline location.",
            file=sys.stderr,
        )
    elif detect_cloud_sync_hazards(resolved_rec.parent):
        print(
            f"Warning: '{_safe(rec_path)}' appears to be inside a cloud-synced directory; "
            "prefer storing the recovery sheet offline.",
            file=sys.stderr,
        )
    return rec_path


def _write_recovery_sheet(
    rec_path: Path,
    vault_folder: Path,
    vault_id: str,
    recovery_key: str,
    *,
    quiet: bool = False,
) -> None:
    _validate_recovery_out_path(rec_path, vault_folder)
    rec_path.parent.mkdir(parents=True, exist_ok=True)
    sheet = format_recovery_sheet(vault_folder, vault_id, recovery_key)
    atomic_write_bytes(rec_path, sheet.encode("utf-8"), fsync_dir=True)
    if not quiet:
        print(f"Recovery sheet saved to: {_safe(rec_path)}")


def _print_recovery_key_banner(recovery_key: str, *, quiet: bool = False) -> None:
    if quiet:
        print(recovery_key)
        return
    print("")
    print("========================================================================")
    print("  FAILOVER RECOVERY KEY (SAVE THIS IN A SAFE, OFFLINE LOCATION!)")
    print("========================================================================")
    print(f"  {recovery_key}")
    print("========================================================================")
    print("  This key can unlock your vault or reset your password if you forget")
    print("  your password. It is NOT shown again unless saved with --recovery-out.")
    print("")


def _build_progress_callback(
    verb: str, *, quiet: bool = False
) -> tuple[ProgressCallback | None, Callable[[], None]]:
    if quiet or not sys.stderr.isatty():
        return None, lambda: None

    used = False

    def _on_progress(completed: int, total: int, _path: Path) -> None:
        nonlocal used
        used = True
        with contextlib.suppress(OSError):
            sys.stderr.write(f"\r{verb}: {completed}/{total} files...")
            sys.stderr.flush()

    def _finish() -> None:
        if used:
            with contextlib.suppress(OSError):
                sys.stderr.write("\n")
                sys.stderr.flush()

    return _on_progress, _finish


def _build_executor(args: argparse.Namespace) -> ExecutionStrategy:
    if getattr(args, "sequential", False):
        return SequentialExecutor()
    workers = getattr(args, "workers", None)
    return ParallelThreadExecutor(max_workers=workers)


def _format_bytes(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _format_duration(seconds: float) -> str:
    elapsed = max(0.0, seconds)
    if elapsed < 60.0:
        return f"{elapsed:.2f}s"
    minutes, rem = divmod(elapsed, 60.0)
    if minutes < 60.0:
        return f"{int(minutes)}m {rem:04.1f}s"
    hours, minutes = divmod(minutes, 60.0)
    return f"{int(hours)}h {int(minutes):02d}m {rem:04.1f}s"


def _guard_cloud_sync(folder: Path, *, force: bool) -> None:
    if force:
        return
    hazards = detect_cloud_sync_hazards(folder)
    if hazards:
        joined = " ".join(hazards)
        raise PathSafetyError(
            f"{joined} Pause cloud synchronization before mutating this vault, "
            "or pass --force to proceed."
        )


def _warn_shred_on_cow(folder: Path, *, quiet: bool) -> None:
    if quiet:
        return
    cow_fs = detect_cow_filesystem(folder)
    if cow_fs is not None:
        print(
            f"Warning: --shred cannot guarantee physical erasure on Copy-on-Write filesystem "
            f"({cow_fs}) or SSDs with wear leveling; use Full Disk Encryption for physical safety.",
            file=sys.stderr,
        )


def _cmd_encrypt(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    force = getattr(args, "force", False)
    shred = getattr(args, "shred", False)
    state = inspect_vault(folder)
    executor = _build_executor(args)
    quiet = getattr(args, "quiet", False)

    if isinstance(state, LockedVault):
        state.encrypt_in_place()

    assert_safe_vault_target(folder, force=force)
    _guard_cloud_sync(folder, force=force)
    if shred:
        _warn_shred_on_cow(folder, quiet=quiet)

    if isinstance(state, UninitializedDir):
        if args.password is not None and getattr(args, "password_stdin", False):
            raise ValueError("Cannot specify both --password and --password-stdin.")
        if args.recovery_out:
            _validate_recovery_out_path(Path(args.recovery_out), folder)
        password = _prompt_new_password(
            provided=args.password,
            from_stdin=getattr(args, "password_stdin", False),
            label="vault password",
        )
        naming: NamingStrategy = (
            SuffixNamingStrategy() if args.keep_names else ObfuscatedNamingStrategy()
        )
        if not quiet:
            print(
                f"Encrypting '{sanitize_terminal_text(str(folder))}' in-place "
                f"(naming={naming.mode}, executor={executor.name})..."
            )

        def _on_recovery_created(vault_id: str, recovery_key: str) -> None:
            _print_recovery_key_banner(recovery_key, quiet=quiet)
            if args.recovery_out:
                _write_recovery_sheet(
                    Path(args.recovery_out),
                    folder,
                    vault_id,
                    recovery_key,
                    quiet=quiet,
                )

        on_progress, finish_progress = _build_progress_callback("Encrypting", quiet=quiet)
        try:
            result = state.init_and_lock(
                password,
                naming_strategy=naming,
                executor=executor,
                on_progress=on_progress,
                on_recovery_key_created=_on_recovery_created,
                shred=shred,
                force=force,
            )
        finally:
            finish_progress()

        if not quiet:
            print(
                f"Locked vault '{_safe(folder)}' in-place "
                f"(id={_safe(result.summary.vault_id[:12])}..., "
                f"encrypted={result.summary.files_processed}, "
                f"skipped={result.summary.files_skipped}, "
                f"data={_format_bytes(result.summary.total_plaintext_bytes)}, "
                f"elapsed={_format_duration(result.summary.elapsed_seconds)})."
            )
        return 0

    if not isinstance(state, UnlockedVault):
        raise InvalidStateTransitionError(f"Unexpected vault state for '{folder}'.")
    if args.keep_names:
        print(
            f"Warning: --keep-names is ignored when re-locking an existing vault "
            f"(using manifest naming={state.manifest.naming_mode}).",
            file=sys.stderr,
        )
    if args.recovery_out:
        print(
            "Warning: --recovery-out is ignored when re-locking an existing vault "
            "(use 'privvault rotate-recovery' to generate a new recovery key).",
            file=sys.stderr,
        )
    credential = _resolve_credential(args)
    if not quiet:
        print(
            f"Re-locking '{_safe(folder)}' in-place "
            f"(naming={state.manifest.naming_mode}, executor={executor.name})..."
        )
    on_progress, finish_progress = _build_progress_callback("Encrypting", quiet=quiet)
    try:
        with state.authenticate(credential) as auth:
            lock_result = auth.encrypt_in_place(
                executor=executor,
                on_progress=on_progress,
                shred=shred,
                force=force,
            )
    finally:
        finish_progress()

    if not quiet:
        print(
            f"Locked vault '{_safe(folder)}' in-place "
            f"(id={_safe(lock_result.summary.vault_id[:12])}..., "
            f"encrypted={lock_result.summary.files_processed}, "
            f"skipped={lock_result.summary.files_skipped}, "
            f"data={_format_bytes(lock_result.summary.total_plaintext_bytes)}, "
            f"elapsed={_format_duration(lock_result.summary.elapsed_seconds)})."
        )
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    force = getattr(args, "force", False)
    state = inspect_vault(folder)
    if not isinstance(state, LockedVault):
        state.decrypt_in_place()

    _guard_cloud_sync(folder, force=force)
    credential = _resolve_credential(args)
    executor = _build_executor(args)
    quiet = getattr(args, "quiet", False)
    if not quiet:
        print(f"Decrypting '{_safe(folder)}' in-place (executor={executor.name})...")
    on_progress, finish_progress = _build_progress_callback("Decrypting", quiet=quiet)
    try:
        with state.authenticate(credential) as auth:
            result = auth.decrypt_in_place(
                executor=executor,
                remove_meta=args.remove_meta,
                on_progress=on_progress,
                force=force,
            )
    finally:
        finish_progress()

    if not quiet:
        meta_note = " (manifest removed)" if args.remove_meta else " (state=unlocked)"
        print(
            f"Decrypted vault '{_safe(folder)}' in-place{meta_note}: "
            f"decrypted={result.summary.files_processed}, "
            f"skipped={result.summary.files_skipped}, "
            f"data={_format_bytes(result.summary.total_plaintext_bytes)}, "
            f"elapsed={_format_duration(result.summary.elapsed_seconds)}."
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    state = inspect_vault(folder)
    if not isinstance(state, LockedVault):
        state.verify_all()

    credential = _resolve_credential(args)
    executor = _build_executor(args)
    quiet = getattr(args, "quiet", False)
    on_progress, finish_progress = _build_progress_callback("Verifying", quiet=quiet)
    try:
        with state.authenticate(credential) as auth:
            verified = auth.verify_all(executor=executor, on_progress=on_progress)
    finally:
        finish_progress()

    if not quiet:
        print(
            f"OK: Vault '{_safe(folder)}' passed manifest HMAC and per-file AEAD verification "
            f"(id={_safe(verified.summary.vault_id[:12])}..., "
            f"files={verified.summary.files_processed}, "
            f"chunks={verified.summary.total_chunks}, "
            f"data={_format_bytes(verified.summary.total_plaintext_bytes)}, "
            f"elapsed={_format_duration(verified.summary.elapsed_seconds)})."
        )
    return 0


def _cmd_passwd(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    force = getattr(args, "force", False)
    rekey = getattr(args, "rekey", False)
    recovery_out = getattr(args, "recovery_out", None)
    state = inspect_vault(folder)
    if isinstance(state, UninitializedDir):
        state.rotate_password()

    _guard_cloud_sync(folder, force=force)
    if recovery_out and not rekey:
        raise ValueError("--recovery-out on 'passwd' requires --rekey.")
    if recovery_out:
        _validate_recovery_out_path(Path(recovery_out), folder)
    new_password_stdin = getattr(args, "new_password_stdin", False)
    if args.new_password is not None and new_password_stdin:
        raise ValueError("Cannot specify both --new-password and --new-password-stdin.")

    quiet = getattr(args, "quiet", False)
    credential = _resolve_credential(args, prompt_text="Enter current vault password: ")
    with state.authenticate(credential) as auth:
        new_password = _prompt_new_password(
            provided=args.new_password,
            from_stdin=new_password_stdin,
            env_var="PRIVVAULT_NEW_PASSWORD",
            label="new vault password",
        )
        if rekey:
            executor = _build_executor(args)
            if not quiet:
                print(
                    f"Rekeying vault '{_safe(folder)}' with a new Master DEK "
                    f"(executor={executor.name})..."
                )
            on_progress, finish_progress = _build_progress_callback("Rekeying", quiet=quiet)
            try:
                rekey_res = auth.rekey_password(
                    new_password,
                    executor=executor,
                    on_progress=on_progress,
                )
            finally:
                finish_progress()
            _print_recovery_key_banner(rekey_res.recovery_key, quiet=quiet)
            if recovery_out:
                _write_recovery_sheet(
                    Path(recovery_out),
                    folder,
                    rekey_res.summary.vault_id,
                    rekey_res.recovery_key,
                    quiet=quiet,
                )
            if not quiet:
                print(
                    f"Rekeyed vault '{_safe(folder)}' "
                    f"(id={_safe(rekey_res.summary.vault_id[:12])}..., "
                    f"rekeyed={rekey_res.summary.files_processed}, "
                    f"state={rekey_res.vault.manifest.state}, "
                    f"elapsed={_format_duration(rekey_res.summary.elapsed_seconds)})."
                )
            return 0

        updated = auth.rotate_password(new_password)

    if not quiet:
        print(
            f"Password updated for vault '{_safe(folder)}' "
            f"(id={_safe(updated.manifest.vault_id[:12])}..., state={updated.manifest.state}). "
            "Note: only the password KEK was rotated (use --rekey to rotate the Master DEK)."
        )
    return 0


def _cmd_rotate_recovery(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    force = getattr(args, "force", False)
    state = inspect_vault(folder)
    if isinstance(state, UninitializedDir):
        state.rotate_recovery_key()

    _guard_cloud_sync(folder, force=force)
    if args.recovery_out:
        _validate_recovery_out_path(Path(args.recovery_out), folder)

    quiet = getattr(args, "quiet", False)
    credential = _resolve_credential(args)
    with state.authenticate(credential) as auth:
        result = auth.rotate_recovery_key()

    _print_recovery_key_banner(result.recovery_key, quiet=quiet)
    if args.recovery_out:
        _write_recovery_sheet(
            Path(args.recovery_out),
            folder,
            result.vault.manifest.vault_id,
            result.recovery_key,
            quiet=quiet,
        )
    if not quiet:
        print(
            f"Recovery key rotated for vault '{_safe(folder)}' "
            f"(id={_safe(result.vault.manifest.vault_id[:12])}..., "
            f"state={result.vault.manifest.state})."
        )
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    force = getattr(args, "force", False)
    quiet = getattr(args, "quiet", False)
    _guard_cloud_sync(folder, force=force)

    if getattr(args, "restore_backup", False):
        restored = restore_manifest_from_backup(folder)
        if not quiet:
            print(
                f"Restored primary manifest from backup for vault '{_safe(folder)}' "
                f"(id={_safe(restored.vault_id[:12])}..., state={restored.state})."
            )
        if args.action is None and args.recovery_key is None and not args.recovery_key_stdin:
            return 0

    state = inspect_vault(folder)
    if isinstance(state, UninitializedDir):
        raise InvalidStateTransitionError(f"Cannot recover an uninitialized directory: {folder}")

    if isinstance(state, UnlockedVault) and args.action == "decrypt":
        state.decrypt_in_place()

    if args.recovery_key is not None and getattr(args, "recovery_key_stdin", False):
        raise ValueError("Cannot specify both --recovery-key and --recovery-key-stdin.")
    new_password_stdin = getattr(args, "new_password_stdin", False)
    if args.new_password is not None and new_password_stdin:
        raise ValueError("Cannot specify both --new-password and --new-password-stdin.")
    recovery_key = _prompt_recovery_key(
        provided=args.recovery_key,
        from_stdin=getattr(args, "recovery_key_stdin", False),
    )
    credential = RecoveryCredential(recovery_key)
    executor = _build_executor(args)

    with state.authenticate(credential) as auth:
        action = args.action
        if isinstance(state, LockedVault):
            # Skip redundant full-vault verify when directly decrypting (decrypt verifies every
            # file's header and chunk AEAD tags before replacing any file on disk).
            if action != "decrypt":
                on_ver, finish_ver = _build_progress_callback("Verifying", quiet=quiet)
                try:
                    verified = auth.verify_all(executor=executor, on_progress=on_ver)
                finally:
                    finish_ver()
                if not quiet:
                    print(
                        f"Recovery key verified for locked vault '{_safe(folder)}' "
                        f"(id={_safe(verified.summary.vault_id[:12])}..., "
                        f"files={verified.summary.files_processed})."
                    )
        elif not quiet:
            print(
                f"Recovery key verified for unlocked vault '{_safe(folder)}' "
                f"(id={_safe(state.manifest.vault_id[:12])}...)."
            )

        if action is None:
            if isinstance(state, UnlockedVault):
                print("Vault is already unlocked. Choose recovery action:")
                print("  [2] reset-password - Set a new password without re-encrypting files")
                choice = input("Enter choice (2 or reset-password): ").strip().lower()
                if choice in ("2", "reset-password", "reset"):
                    action = "reset-password"
                else:
                    print(f"Error: invalid choice '{_safe(choice)}'.", file=sys.stderr)
                    return 1
            else:
                print("Choose recovery action:")
                print("  [1] decrypt        - Decrypt vault contents in-place")
                print("  [2] reset-password - Set a new password without re-encrypting files")
                choice = input("Enter choice (1/2 or decrypt/reset-password): ").strip().lower()
                if choice in ("1", "decrypt"):
                    action = "decrypt"
                elif choice in ("2", "reset-password", "reset"):
                    action = "reset-password"
                else:
                    print(f"Error: invalid choice '{_safe(choice)}'.", file=sys.stderr)
                    return 1

        if action == "decrypt":
            on_dec, finish_dec = _build_progress_callback("Decrypting", quiet=quiet)
            try:
                result = auth.decrypt_in_place(
                    executor=executor,
                    remove_meta=args.remove_meta,
                    on_progress=on_dec,
                    force=force,
                )
            finally:
                finish_dec()
            if not quiet:
                print(
                    f"Recovered and decrypted {result.summary.files_processed} file(s) "
                    f"in-place in '{_safe(folder)}' "
                    f"(data={_format_bytes(result.summary.total_plaintext_bytes)}, "
                    f"elapsed={_format_duration(result.summary.elapsed_seconds)})."
                )
            return 0

        if action == "reset-password":
            new_password = _prompt_new_password(
                provided=args.new_password,
                from_stdin=new_password_stdin,
                env_var="PRIVVAULT_NEW_PASSWORD",
                label="new vault password",
            )
            updated = auth.rotate_password(new_password)
            if not quiet:
                print(
                    f"Password reset complete for vault '{_safe(folder)}' "
                    f"(id={_safe(updated.manifest.vault_id[:12])}...)."
                )
            return 0

    print(f"Error: unknown recovery action '{_safe(action)}'.", file=sys.stderr)
    return 1


def _cmd_status(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    status = get_vault_status(folder)
    if getattr(args, "json_output", False):
        payload = {
            "vault_dir": str(status.vault_dir),
            "state": status.state,
            "vault_id": status.vault_id,
            "naming_mode": status.naming_mode,
            "encrypted_files": status.encrypted_files,
            "plaintext_files": status.plaintext_files,
            "manifest_valid": status.manifest_valid,
            "manifest_error": status.manifest_error,
        }
        print(json.dumps(payload, indent=2))
        return 0 if status.manifest_valid else 2

    print(f"Vault Directory : {sanitize_terminal_text(str(status.vault_dir))}")
    print(f"State           : {status.state}")
    print(
        f"Vault ID        : {sanitize_terminal_text(status.vault_id) if status.vault_id else 'N/A'}"
    )
    print(f"Naming Strategy : {status.naming_mode or 'N/A'}")
    print(f"Encrypted Files : {status.encrypted_files}")
    print(f"Plaintext Files : {status.plaintext_files}")
    if status.manifest_valid:
        print("Manifest Status : valid")
        return 0
    safe_err = sanitize_terminal_text(status.manifest_error or "")
    print(f"Manifest Status : INVALID ({safe_err})")
    return 2


def _add_execution_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--sequential",
        action="store_true",
        help="Use deterministic single-threaded execution instead of thread pool.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Number of worker threads for parallel file processing.",
    )


def _add_quiet_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress output and informational banners.",
    )


def _add_credential_args(
    parser: argparse.ArgumentParser,
    *,
    pw_help: str = (
        "Vault password (prefer --password-stdin or PRIVVAULT_PASSWORD on shared systems)."
    ),
    use_recovery_help: str = "Authenticate using the failover recovery key.",
) -> None:
    parser.add_argument("--use-recovery", action="store_true", help=use_recovery_help)
    parser.add_argument("--password", help=pw_help)
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the vault password from the first line of stdin.",
    )
    parser.add_argument(
        "--recovery-key",
        help="Failover recovery key (prefer --recovery-key-stdin or PRIVVAULT_RECOVERY_KEY).",
    )
    parser.add_argument(
        "--recovery-key-stdin",
        action="store_true",
        help="Read the failover recovery key from the first line of stdin.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privvault",
        description=(
            "Cross-platform in-place recursive folder encryption engine & CLI "
            "(Argon2id + per-file streaming AES-256-GCM + failover recovery key)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"privvault {__version__}")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Show full Python traceback on unexpected internal errors.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # encrypt
    p_enc = subparsers.add_parser(
        "encrypt", help="Encrypt a folder recursively in-place (or re-lock an unlocked vault)."
    )
    p_enc.add_argument("folder", help="Path to the folder to encrypt in-place.")
    p_enc.add_argument(
        "--keep-names",
        action="store_true",
        help="Use `<filename>.pvf` suffix naming instead of random obfuscated `.pvf` names.",
    )
    p_enc.add_argument(
        "--recovery-out",
        help=(
            "Save a printable failover recovery sheet to this external file path (new vaults only)."
        ),
    )
    p_enc.add_argument(
        "--shred",
        action="store_true",
        help=(
            "Overwrite plaintext originals with a single zero pass + fsync before unlinking "
            "(NIST SP 800-88 Clear; effective on HDDs/non-CoW filesystems)."
        ),
    )
    p_enc.add_argument(
        "--force",
        action="store_true",
        help="Override dangerous system-path and cloud-sync safety guardrails.",
    )
    _add_credential_args(
        p_enc,
        use_recovery_help="Authenticate an unlocked vault using the failover recovery key.",
    )
    _add_execution_args(p_enc)
    _add_quiet_arg(p_enc)
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser(
        "decrypt", help="Decrypt all `.pvf` files in a vault folder in-place."
    )
    p_dec.add_argument("folder", help="Path to the locked vault folder.")
    p_dec.add_argument(
        "--remove-meta",
        action="store_true",
        help="Remove `.privvault.meta` after decrypting (returns folder to uninitialized state).",
    )
    p_dec.add_argument(
        "--force",
        action="store_true",
        help="Override cloud-sync safety guardrails.",
    )
    _add_credential_args(
        p_dec,
        use_recovery_help=(
            "Unlock the vault using the failover recovery key instead of the password."
        ),
    )
    _add_execution_args(p_dec)
    _add_quiet_arg(p_dec)
    p_dec.set_defaults(func=_cmd_decrypt)

    # verify
    p_ver = subparsers.add_parser(
        "verify", help="Verify manifest HMAC and every `.pvf` file's AEAD tags without modifying."
    )
    p_ver.add_argument("folder", help="Path to the locked vault folder.")
    _add_credential_args(
        p_ver,
        use_recovery_help="Verify using the failover recovery key instead of the password.",
    )
    _add_execution_args(p_ver)
    _add_quiet_arg(p_ver)
    p_ver.set_defaults(func=_cmd_verify)

    # passwd
    p_pw = subparsers.add_parser(
        "passwd",
        help="Rotate the vault password (or full Master DEK + re-encrypt files with --rekey).",
    )
    p_pw.add_argument("folder", help="Path to the vault folder.")
    _add_credential_args(
        p_pw,
        pw_help="Current vault password (prefer --password-stdin or PRIVVAULT_PASSWORD).",
        use_recovery_help="Authorize the password change using the failover recovery key.",
    )
    p_pw.add_argument(
        "--new-password",
        help="New vault password (prefer --new-password-stdin or PRIVVAULT_NEW_PASSWORD).",
    )
    p_pw.add_argument(
        "--new-password-stdin",
        action="store_true",
        help=(
            "Read the new vault password from stdin "
            "(second line if combined with --password-stdin or --recovery-key-stdin)."
        ),
    )
    p_pw.add_argument(
        "--rekey",
        action="store_true",
        help=(
            "Generate a new Master DEK and recovery key, and stream-re-encrypt all `.pvf` files "
            "in-place (revokes any previously compromised DEK)."
        ),
    )
    p_pw.add_argument(
        "--recovery-out",
        help="Save the new failover recovery sheet when using --rekey.",
    )
    p_pw.add_argument(
        "--force",
        action="store_true",
        help="Override cloud-sync safety guardrails.",
    )
    _add_execution_args(p_pw)
    _add_quiet_arg(p_pw)
    p_pw.set_defaults(func=_cmd_passwd)

    # rotate-recovery
    p_rot = subparsers.add_parser(
        "rotate-recovery",
        help="Rotate the failover recovery key in-place without re-encrypting any files.",
    )
    p_rot.add_argument("folder", help="Path to the vault folder.")
    p_rot.add_argument(
        "--recovery-out",
        help="Save the new printable failover recovery sheet to this external file path.",
    )
    p_rot.add_argument(
        "--force",
        action="store_true",
        help="Override cloud-sync safety guardrails.",
    )
    _add_credential_args(
        p_rot,
        use_recovery_help="Authorize recovery key rotation using the current recovery key.",
    )
    _add_quiet_arg(p_rot)
    p_rot.set_defaults(func=_cmd_rotate_recovery)

    # recover
    p_rec = subparsers.add_parser(
        "recover", help="Interactive failover recovery using the recovery key."
    )
    p_rec.add_argument("folder", help="Path to the vault folder.")
    p_rec.add_argument(
        "--action",
        choices=("decrypt", "reset-password"),
        help="Optional non-interactive recovery action.",
    )
    p_rec.add_argument(
        "--remove-meta",
        action="store_true",
        help="Remove `.privvault.meta` after decrypting.",
    )
    p_rec.add_argument(
        "--restore-backup",
        action="store_true",
        help="Restore a missing/corrupted `.privvault.meta` from `.privvault.meta.bak`.",
    )
    p_rec.add_argument(
        "--force",
        action="store_true",
        help="Override cloud-sync and tree-digest safety guardrails.",
    )
    p_rec.add_argument(
        "--recovery-key",
        help="Failover recovery key (prefer --recovery-key-stdin or PRIVVAULT_RECOVERY_KEY).",
    )
    p_rec.add_argument(
        "--recovery-key-stdin",
        action="store_true",
        help="Read the failover recovery key from the first line of stdin.",
    )
    p_rec.add_argument(
        "--new-password",
        help=(
            "New password when resetting password "
            "(prefer --new-password-stdin or PRIVVAULT_NEW_PASSWORD)."
        ),
    )
    p_rec.add_argument(
        "--new-password-stdin",
        action="store_true",
        help=(
            "Read the new password from stdin when resetting password "
            "(second line if combined with --recovery-key-stdin)."
        ),
    )
    _add_execution_args(p_rec)
    _add_quiet_arg(p_rec)
    p_rec.set_defaults(func=_cmd_recover)

    # status
    p_st = subparsers.add_parser(
        "status", help="Inspect vault state, file counts, and manifest integrity (no password)."
    )
    p_st.add_argument("folder", help="Path to the folder to inspect.")
    p_st.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON status output.",
    )
    p_st.set_defaults(func=_cmd_status)

    return parser


EXIT_IO_ERROR = 3
EXIT_INTERNAL_ERROR = 4

_MEDIA_DISCONNECT_ERRNOS: frozenset[int] = frozenset(
    code
    for code in (
        getattr(errno, "EIO", None),
        getattr(errno, "ENODEV", None),
        getattr(errno, "ENXIO", None),
        getattr(errno, "ESTALE", None),
    )
    if code is not None
)


def _format_os_error(exc: OSError) -> str:
    if exc.errno in _MEDIA_DISCONNECT_ERRNOS:
        return (
            f"I/O error: {exc} "
            "(the underlying storage or removable/locked media may have been "
            "locked, disconnected, or removed mid-operation)."
        )
    if exc.errno == getattr(errno, "ENOSPC", None):
        return f"I/O error: {exc} (no space left on target device; free up disk space and retry)."
    return f"I/O error: {exc}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        PrivVaultError,
        ValueError,
        FileExistsError,
        FileNotFoundError,
        NotADirectoryError,
        EOFError,
    ) as e:
        print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            print("Error: Broken pipe.", file=sys.stderr)
        return EXIT_IO_ERROR
    except OSError as e:
        with contextlib.suppress(OSError):
            print(f"Error: {sanitize_terminal_text(_format_os_error(e))}", file=sys.stderr)
        return EXIT_IO_ERROR
    except KeyboardInterrupt:
        with contextlib.suppress(OSError):
            print("\nAborted.", file=sys.stderr)
        return 130
    except Exception as e:
        if getattr(args, "debug", False):
            raise
        with contextlib.suppress(OSError):
            safe_msg = sanitize_terminal_text(str(e))
            print(
                f"Error: Unexpected internal error ({type(e).__name__}): {safe_msg} "
                "(re-run with --debug for traceback).",
                file=sys.stderr,
            )
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
