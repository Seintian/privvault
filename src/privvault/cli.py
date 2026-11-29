"""Command-line interface for privvault."""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
from pathlib import Path
from typing import Sequence

from privvault import __version__
from privvault.crypto import PrivVaultError
from privvault.vault import (
    change_password,
    decrypt_vault,
    encrypt_folder,
    format_recovery_sheet,
    verify_vault,
)


def _default_vault_path(folder: Path) -> Path:
    resolved = folder.resolve()
    return resolved.parent / f"{resolved.name}.pvault"


def _default_output_dir(vault_path: Path) -> Path:
    if vault_path.suffix == ".pvault":
        return vault_path.with_suffix("")
    return vault_path.parent / f"{vault_path.name}.decrypted"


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


def _format_bytes(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _cmd_encrypt(args: argparse.Namespace) -> int:
    source_dir = Path(args.folder)
    if not source_dir.exists() or not source_dir.is_dir():
        print(f"Error: source folder not found or not a directory: {source_dir}", file=sys.stderr)
        return 1

    output_path = Path(args.output) if args.output else _default_vault_path(source_dir)
    if output_path.exists() and not args.force:
        print(
            f"Error: output vault already exists: {output_path} (use --force to overwrite)",
            file=sys.stderr,
        )
        return 1

    password = _prompt_new_password(provided=args.password, label="vault password")

    print(f"Encrypting '{source_dir}' -> '{output_path}' ...")
    result = encrypt_folder(
        source_dir=source_dir,
        output_path=output_path,
        password=password,
        verify_after=True,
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
        sheet = format_recovery_sheet(result.vault_path, result.vault_id, result.recovery_key)
        rec_path.write_text(sheet, encoding="utf-8")
        if os.name != "nt":
            os.chmod(rec_path, 0o600)
        print(f"Recovery sheet saved to: {rec_path}")

    print(
        f"Vault created & verified: {result.vault_path} "
        f"(id={result.vault_id[:12]}..., chunks={result.chunk_count}, "
        f"archive={_format_bytes(result.total_plaintext_bytes)})"
    )

    if args.delete_source:
        if not result.verified:
            print("Error: refusing to delete source because verification did not run.", file=sys.stderr)
            return 1
        shutil.rmtree(source_dir)
        print(f"Deleted source folder after verification: {source_dir}")

    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if not vault_path.is_file():
        print(f"Error: vault file not found: {vault_path}", file=sys.stderr)
        return 1

    output_dir = Path(args.output) if args.output else _default_output_dir(vault_path)

    password: str | None = None
    recovery_key: str | None = None
    if args.use_recovery or args.recovery_key is not None:
        recovery_key = _prompt_recovery_key(provided=args.recovery_key)
    else:
        password = _prompt_password(provided=args.password)

    print(f"Decrypting '{vault_path}' -> '{output_dir}' ...")
    result = decrypt_vault(
        vault_path=vault_path,
        output_dir=output_dir,
        password=password,
        recovery_key=recovery_key,
        force=args.force,
    )
    print(
        f"Decrypted {result.files_extracted} file(s) to '{result.output_dir}' "
        f"(chunks={result.chunk_count}, archive={_format_bytes(result.total_plaintext_bytes)})."
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if not vault_path.is_file():
        print(f"Error: vault file not found: {vault_path}", file=sys.stderr)
        return 1

    password: str | None = None
    recovery_key: str | None = None
    if args.use_recovery or args.recovery_key is not None:
        recovery_key = _prompt_recovery_key(provided=args.recovery_key)
    else:
        password = _prompt_password(provided=args.password)

    result = verify_vault(vault_path, password=password, recovery_key=recovery_key)
    print(
        f"OK: Vault '{vault_path.name}' passed header MAC and chunk authentication "
        f"(id={result.vault_id[:12]}..., chunks={result.chunk_count}, "
        f"archive={_format_bytes(result.total_plaintext_bytes)})."
    )
    return 0


def _cmd_passwd(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if not vault_path.is_file():
        print(f"Error: vault file not found: {vault_path}", file=sys.stderr)
        return 1

    current_password: str | None = None
    recovery_key: str | None = None
    if args.use_recovery or args.recovery_key is not None:
        recovery_key = _prompt_recovery_key(provided=args.recovery_key)
    else:
        current_password = _prompt_password(
            provided=args.password, prompt="Enter current vault password: "
        )

    new_password = _prompt_new_password(
        provided=args.new_password,
        env_var="PRIVVAULT_NEW_PASSWORD",
        label="new vault password",
    )

    vault_id = change_password(
        vault_path=vault_path,
        new_password=new_password,
        current_password=current_password,
        recovery_key=recovery_key,
    )
    print(f"Password updated for vault '{vault_path.name}' (id={vault_id[:12]}...).")
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if not vault_path.is_file():
        print(f"Error: vault file not found: {vault_path}", file=sys.stderr)
        return 1

    recovery_key = _prompt_recovery_key(provided=args.recovery_key)
    verify_res = verify_vault(vault_path, recovery_key=recovery_key)
    print(
        f"Recovery key verified for vault '{vault_path.name}' "
        f"(id={verify_res.vault_id[:12]}..., chunks={verify_res.chunk_count})."
    )

    action = args.action
    if action is None:
        print("Choose recovery action:")
        print("  [1] decrypt        - Decrypt vault contents to a folder")
        print("  [2] reset-password - Set a new password without re-encrypting data")
        choice = input("Enter choice (1/2 or decrypt/reset-password): ").strip().lower()
        if choice in ("1", "decrypt"):
            action = "decrypt"
        elif choice in ("2", "reset-password", "reset"):
            action = "reset-password"
        else:
            print(f"Error: invalid choice '{choice}'.", file=sys.stderr)
            return 1

    if action == "decrypt":
        if args.output:
            output_dir = Path(args.output)
        else:
            default_out = _default_output_dir(vault_path)
            if args.action is None:
                entered = input(f"Output directory [{default_out}]: ").strip()
                output_dir = Path(entered) if entered else default_out
            else:
                output_dir = default_out

        result = decrypt_vault(
            vault_path=vault_path,
            output_dir=output_dir,
            recovery_key=recovery_key,
            force=args.force,
        )
        print(f"Recovered {result.files_extracted} file(s) to '{result.output_dir}'.")
        return 0

    if action == "reset-password":
        new_password = _prompt_new_password(
            provided=args.new_password,
            env_var="PRIVVAULT_NEW_PASSWORD",
            label="new vault password",
        )
        vault_id = change_password(
            vault_path=vault_path,
            new_password=new_password,
            recovery_key=recovery_key,
        )
        print(f"Password reset complete for vault '{vault_path.name}' (id={vault_id[:12]}...).")
        return 0

    print(f"Error: unknown recovery action '{action}'.", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privvault",
        description=(
            "Cross-platform folder encryption CLI with envelope encryption "
            "(Argon2id + AES-256-GCM streaming + failover recovery key)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"privvault {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # encrypt
    p_enc = subparsers.add_parser("encrypt", help="Encrypt a folder into a .pvault archive.")
    p_enc.add_argument("folder", help="Path to the source folder to encrypt.")
    p_enc.add_argument("-o", "--output", help="Output .pvault file path (default: <folder>.pvault).")
    p_enc.add_argument(
        "--delete-source",
        action="store_true",
        help="Delete the source folder AFTER the encrypted vault is verified.",
    )
    p_enc.add_argument(
        "--recovery-out",
        help="Save a printable failover recovery sheet to this file path.",
    )
    p_enc.add_argument("--force", action="store_true", help="Overwrite existing output vault file.")
    p_enc.add_argument(
        "--password",
        help="Password (for non-interactive automation; prefer interactive prompt or PRIVVAULT_PASSWORD).",
    )
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser("decrypt", help="Decrypt a .pvault archive to a folder.")
    p_dec.add_argument("vault", help="Path to the .pvault file.")
    p_dec.add_argument("-o", "--output", help="Destination directory for decrypted files.")
    p_dec.add_argument(
        "--use-recovery",
        action="store_true",
        help="Unlock the vault using the failover recovery key instead of the password.",
    )
    p_dec.add_argument("--force", action="store_true", help="Allow extracting into a non-empty directory.")
    p_dec.add_argument("--password", help="Vault password (for non-interactive automation).")
    p_dec.add_argument("--recovery-key", help="Failover recovery key (for non-interactive automation).")
    p_dec.set_defaults(func=_cmd_decrypt)

    # recover
    p_rec = subparsers.add_parser(
        "recover", help="Interactive failover recovery using the recovery key."
    )
    p_rec.add_argument("vault", help="Path to the .pvault file.")
    p_rec.add_argument(
        "--action",
        choices=("decrypt", "reset-password"),
        help="Optional non-interactive recovery action.",
    )
    p_rec.add_argument("-o", "--output", help="Destination directory when decrypting.")
    p_rec.add_argument("--force", action="store_true", help="Allow extracting into a non-empty directory.")
    p_rec.add_argument("--recovery-key", help="Failover recovery key (for non-interactive automation).")
    p_rec.add_argument("--new-password", help="New password when resetting password.")
    p_rec.set_defaults(func=_cmd_recover)

    # passwd
    p_pw = subparsers.add_parser(
        "passwd", help="Change the vault password without re-encrypting the payload."
    )
    p_pw.add_argument("vault", help="Path to the .pvault file.")
    p_pw.add_argument(
        "--use-recovery",
        action="store_true",
        help="Authorize the password change using the failover recovery key.",
    )
    p_pw.add_argument("--password", help="Current vault password (for non-interactive automation).")
    p_pw.add_argument("--recovery-key", help="Failover recovery key (for non-interactive automation).")
    p_pw.add_argument("--new-password", help="New vault password (for non-interactive automation).")
    p_pw.set_defaults(func=_cmd_passwd)

    # verify
    p_ver = subparsers.add_parser(
        "verify", help="Verify vault header and all chunk authentication tags without extracting."
    )
    p_ver.add_argument("vault", help="Path to the .pvault file.")
    p_ver.add_argument(
        "--use-recovery",
        action="store_true",
        help="Verify using the failover recovery key instead of the password.",
    )
    p_ver.add_argument("--password", help="Vault password (for non-interactive automation).")
    p_ver.add_argument("--recovery-key", help="Failover recovery key (for non-interactive automation).")
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PrivVaultError, ValueError, FileExistsError, FileNotFoundError, NotADirectoryError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
