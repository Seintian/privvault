"""Command-line interface for privvault in-place recursive folder encryption."""

from __future__ import annotations

import argparse
import contextlib
import errno
import getpass
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from privvault import __version__
from privvault.errors import InvalidStateTransitionError, PrivVaultError
from privvault.recovery import format_recovery_sheet
from privvault.state import (
    Credential,
    LockedVault,
    PasswordCredential,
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


def _prompt_new_password(
    *,
    provided: str | None = None,
    env_var: str = "PRIVVAULT_PASSWORD",
    label: str = "vault password",
) -> str:
    if provided is not None:
        if not provided:
            raise ValueError("Password must not be empty.")
        return provided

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
    env_var: str = "PRIVVAULT_PASSWORD",
    prompt: str = "Enter vault password: ",
) -> str:
    if provided is not None:
        return provided
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    return getpass.getpass(prompt)


def _prompt_recovery_key(
    *,
    provided: str | None = None,
    env_var: str = "PRIVVAULT_RECOVERY_KEY",
) -> str:
    if provided is not None:
        return provided
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    return getpass.getpass("Enter failover recovery key: ").strip()


def _resolve_credential(
    args: argparse.Namespace,
    *,
    password_prompt: str = "Enter vault password: ",
) -> Credential:
    if getattr(args, "use_recovery", False) or getattr(args, "recovery_key", None) is not None:
        return RecoveryCredential(_prompt_recovery_key(provided=args.recovery_key))
    return PasswordCredential(_prompt_password(provided=args.password, prompt=password_prompt))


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


def _cmd_encrypt(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    state = inspect_vault(folder)
    executor = _build_executor(args)

    if isinstance(state, LockedVault):
        state.encrypt_in_place()

    if isinstance(state, UninitializedDir):
        password = _prompt_new_password(provided=args.password, label="vault password")
        naming: NamingStrategy = (
            SuffixNamingStrategy() if args.keep_names else ObfuscatedNamingStrategy()
        )
        print(f"Encrypting '{folder}' in-place (naming={naming.mode}, executor={executor.name})...")
        result = state.init_and_lock(
            password,
            naming_strategy=naming,
            executor=executor,
        )

        print("")
        print("========================================================================")
        print("  FAILOVER RECOVERY KEY (SAVE THIS IN A SAFE, OFFLINE LOCATION!)")
        print("========================================================================")
        print(f"  {result.recovery_key}")
        print("========================================================================")
        print("  This key can unlock your vault or reset your password if you forget")
        print("  your password. It is NOT shown again unless saved with --recovery-out.")
        print("")

        if args.recovery_out:
            rec_path = Path(args.recovery_out)
            rec_path.parent.mkdir(parents=True, exist_ok=True)
            sheet = format_recovery_sheet(folder, result.summary.vault_id, result.recovery_key)
            rec_path.write_text(sheet, encoding="utf-8")
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(rec_path, 0o600)
            print(f"Recovery sheet saved to: {rec_path}")

        print(
            f"Locked vault '{folder}' in-place "
            f"(id={result.summary.vault_id[:12]}..., "
            f"encrypted={result.summary.files_processed}, "
            f"skipped={result.summary.files_skipped}, "
            f"data={_format_bytes(result.summary.total_plaintext_bytes)}, "
            f"elapsed={_format_duration(result.summary.elapsed_seconds)})."
        )
        return 0

    assert isinstance(state, UnlockedVault)
    credential = _resolve_credential(args)
    print(
        f"Re-locking '{folder}' in-place "
        f"(naming={state.manifest.naming_mode}, executor={executor.name})..."
    )
    with state.authenticate(credential) as auth:
        lock_result = auth.encrypt_in_place(executor=executor)

    print(
        f"Locked vault '{folder}' in-place "
        f"(id={lock_result.summary.vault_id[:12]}..., "
        f"encrypted={lock_result.summary.files_processed}, "
        f"skipped={lock_result.summary.files_skipped}, "
        f"data={_format_bytes(lock_result.summary.total_plaintext_bytes)}, "
        f"elapsed={_format_duration(lock_result.summary.elapsed_seconds)})."
    )
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    state = inspect_vault(folder)
    if not isinstance(state, LockedVault):
        state.decrypt_in_place()

    credential = _resolve_credential(args)
    executor = _build_executor(args)
    print(f"Decrypting '{folder}' in-place (executor={executor.name})...")
    with state.authenticate(credential) as auth:
        result = auth.decrypt_in_place(executor=executor, remove_meta=args.remove_meta)

    meta_note = " (manifest removed)" if args.remove_meta else " (state=unlocked)"
    print(
        f"Decrypted vault '{folder}' in-place{meta_note}: "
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
    with state.authenticate(credential) as auth:
        verified = auth.verify_all(executor=executor)

    print(
        f"OK: Vault '{folder}' passed manifest HMAC and per-file AEAD verification "
        f"(id={verified.summary.vault_id[:12]}..., "
        f"files={verified.summary.files_processed}, "
        f"chunks={verified.summary.total_chunks}, "
        f"data={_format_bytes(verified.summary.total_plaintext_bytes)}, "
        f"elapsed={_format_duration(verified.summary.elapsed_seconds)})."
    )
    return 0


def _cmd_passwd(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    state = inspect_vault(folder)
    if isinstance(state, UninitializedDir):
        state.rotate_password()

    credential = _resolve_credential(args, password_prompt="Enter current vault password: ")
    new_password = _prompt_new_password(
        provided=args.new_password,
        env_var="PRIVVAULT_NEW_PASSWORD",
        label="new vault password",
    )

    with state.authenticate(credential) as auth:
        updated = auth.rotate_password(new_password)

    print(
        f"Password updated for vault '{folder}' "
        f"(id={updated.manifest.vault_id[:12]}..., state={updated.manifest.state})."
    )
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    state = inspect_vault(folder)
    if isinstance(state, UninitializedDir):
        raise InvalidStateTransitionError(f"Cannot recover an uninitialized directory: {folder}")

    recovery_key = _prompt_recovery_key(provided=args.recovery_key)
    credential = RecoveryCredential(recovery_key)
    executor = _build_executor(args)

    with state.authenticate(credential) as auth:
        if isinstance(state, LockedVault):
            verified = auth.verify_all(executor=executor)
            print(
                f"Recovery key verified for locked vault '{folder}' "
                f"(id={verified.summary.vault_id[:12]}..., "
                f"files={verified.summary.files_processed})."
            )
        else:
            print(
                f"Recovery key verified for unlocked vault '{folder}' "
                f"(id={state.manifest.vault_id[:12]}...)."
            )

        action = args.action
        if action is None:
            print("Choose recovery action:")
            print("  [1] decrypt        - Decrypt vault contents in-place")
            print("  [2] reset-password - Set a new password without re-encrypting files")
            choice = input("Enter choice (1/2 or decrypt/reset-password): ").strip().lower()
            if choice in ("1", "decrypt"):
                action = "decrypt"
            elif choice in ("2", "reset-password", "reset"):
                action = "reset-password"
            else:
                print(f"Error: invalid choice '{choice}'.", file=sys.stderr)
                return 1

        if action == "decrypt":
            result = auth.decrypt_in_place(executor=executor, remove_meta=args.remove_meta)
            print(
                f"Recovered and decrypted {result.summary.files_processed} file(s) "
                f"in-place in '{folder}' "
                f"(data={_format_bytes(result.summary.total_plaintext_bytes)}, "
                f"elapsed={_format_duration(result.summary.elapsed_seconds)})."
            )
            return 0

        if action == "reset-password":
            new_password = _prompt_new_password(
                provided=args.new_password,
                env_var="PRIVVAULT_NEW_PASSWORD",
                label="new vault password",
            )
            updated = auth.rotate_password(new_password)
            print(
                f"Password reset complete for vault '{folder}' "
                f"(id={updated.manifest.vault_id[:12]}...)."
            )
            return 0

    print(f"Error: unknown recovery action '{action}'.", file=sys.stderr)
    return 1


def _cmd_status(args: argparse.Namespace) -> int:
    folder = Path(args.folder)
    status = get_vault_status(folder)
    print(f"Vault Directory : {status.vault_dir}")
    print(f"State           : {status.state}")
    print(f"Vault ID        : {status.vault_id or 'N/A'}")
    print(f"Naming Strategy : {status.naming_mode or 'N/A'}")
    print(f"Encrypted Files : {status.encrypted_files}")
    print(f"Plaintext Files : {status.plaintext_files}")
    if status.manifest_valid:
        print("Manifest Status : valid")
        return 0
    print(f"Manifest Status : INVALID ({status.manifest_error})")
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
        help="Save a printable failover recovery sheet to this file path (new vaults only).",
    )
    p_enc.add_argument(
        "--use-recovery",
        action="store_true",
        help="Authenticate an unlocked vault using the failover recovery key.",
    )
    p_enc.add_argument("--password", help="Vault password (for non-interactive automation).")
    p_enc.add_argument("--recovery-key", help="Failover recovery key (for non-interactive use).")
    _add_execution_args(p_enc)
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser(
        "decrypt", help="Decrypt all `.pvf` files in a vault folder in-place."
    )
    p_dec.add_argument("folder", help="Path to the locked vault folder.")
    p_dec.add_argument(
        "--use-recovery",
        action="store_true",
        help="Unlock the vault using the failover recovery key instead of the password.",
    )
    p_dec.add_argument(
        "--remove-meta",
        action="store_true",
        help="Remove `.privvault.meta` after decrypting (returns folder to uninitialized state).",
    )
    p_dec.add_argument("--password", help="Vault password (for non-interactive automation).")
    p_dec.add_argument("--recovery-key", help="Failover recovery key (for non-interactive use).")
    _add_execution_args(p_dec)
    p_dec.set_defaults(func=_cmd_decrypt)

    # verify
    p_ver = subparsers.add_parser(
        "verify", help="Verify manifest HMAC and every `.pvf` file's AEAD tags without modifying."
    )
    p_ver.add_argument("folder", help="Path to the locked vault folder.")
    p_ver.add_argument(
        "--use-recovery",
        action="store_true",
        help="Verify using the failover recovery key instead of the password.",
    )
    p_ver.add_argument("--password", help="Vault password (for non-interactive automation).")
    p_ver.add_argument("--recovery-key", help="Failover recovery key (for non-interactive use).")
    _add_execution_args(p_ver)
    p_ver.set_defaults(func=_cmd_verify)

    # passwd
    p_pw = subparsers.add_parser(
        "passwd", help="Rotate the vault password in-place without re-encrypting any files."
    )
    p_pw.add_argument("folder", help="Path to the vault folder.")
    p_pw.add_argument(
        "--use-recovery",
        action="store_true",
        help="Authorize the password change using the failover recovery key.",
    )
    p_pw.add_argument("--password", help="Current vault password (for non-interactive automation).")
    p_pw.add_argument("--recovery-key", help="Failover recovery key (for non-interactive use).")
    p_pw.add_argument("--new-password", help="New vault password (for non-interactive automation).")
    p_pw.set_defaults(func=_cmd_passwd)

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
    p_rec.add_argument("--recovery-key", help="Failover recovery key (for non-interactive use).")
    p_rec.add_argument("--new-password", help="New password when resetting password.")
    _add_execution_args(p_rec)
    p_rec.set_defaults(func=_cmd_recover)

    # status
    p_st = subparsers.add_parser(
        "status", help="Inspect vault state, file counts, and manifest integrity (no password)."
    )
    p_st.add_argument("folder", help="Path to the folder to inspect.")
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
    ) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            print("Error: Broken pipe.", file=sys.stderr)
        return EXIT_IO_ERROR
    except OSError as e:
        with contextlib.suppress(OSError):
            print(f"Error: {_format_os_error(e)}", file=sys.stderr)
        return EXIT_IO_ERROR
    except KeyboardInterrupt:
        with contextlib.suppress(OSError):
            print("\nAborted.", file=sys.stderr)
        return 130
    except Exception as e:
        if getattr(args, "debug", False):
            raise
        with contextlib.suppress(OSError):
            print(
                f"Error: Unexpected internal error ({type(e).__name__}): {e} "
                "(re-run with --debug for traceback).",
                file=sys.stderr,
            )
        return EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
