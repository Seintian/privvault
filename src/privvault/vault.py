"""High-level vault operations: streaming tar encryption, safe extraction, verify, and passwd."""

from __future__ import annotations

import io
import os
import posixpath
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from privvault.crypto import (
    DEFAULT_CHUNK_SIZE,
    Argon2Params,
    VaultHeader,
    UnsafeArchiveError,
    VaultIntegrityError,
    build_password_slot,
    create_header,
    encrypt_chunk,
    generate_dek,
    generate_recovery_key,
    read_and_decrypt_chunk,
    read_header,
    serialize_header,
    unwrap_dek_with_password,
    unwrap_dek_with_recovery_key,
    write_header,
)


@dataclass(frozen=True)
class EncryptResult:
    """Result summary returned by `encrypt_folder`."""

    vault_path: Path
    vault_id: str
    recovery_key: str
    chunk_count: int
    total_plaintext_bytes: int
    verified: bool


@dataclass(frozen=True)
class VerifyResult:
    """Result summary returned by `verify_vault`."""

    vault_id: str
    chunk_count: int
    total_plaintext_bytes: int


@dataclass(frozen=True)
class DecryptResult:
    """Result summary returned by `decrypt_vault`."""

    output_dir: Path
    vault_id: str
    files_extracted: int
    chunk_count: int
    total_plaintext_bytes: int


class ChunkEncryptingWriter(io.RawIOBase):
    """Streaming writer that encrypts written bytes into authenticated AES-256-GCM chunks."""

    def __init__(self, out_stream: BinaryIO, dek: bytes, header: VaultHeader) -> None:
        self._out = out_stream
        self._aesgcm = AESGCM(dek)
        self._payload_hash = header.payload_header_hash
        self._base_nonce = header.base_nonce
        self._chunk_size = header.chunk_size
        self._buf = bytearray()
        self._chunk_index = 0
        self._total_plaintext_bytes = 0
        self._finalized = False

    @property
    def chunk_count(self) -> int:
        return self._chunk_index

    @property
    def total_plaintext_bytes(self) -> int:
        return self._total_plaintext_bytes

    def writable(self) -> bool:
        return True

    def write(self, b: bytes | bytearray | memoryview) -> int:
        if self._finalized:
            raise ValueError("Cannot write to finalized ChunkEncryptingWriter.")
        data = bytes(b)
        if not data:
            return 0
        self._buf.extend(data)
        self._total_plaintext_bytes += len(data)

        # Keep at least 1 byte buffered (strictly `>` instead of `>=`) so `finalize()`
        # always knows which chunk is truly the final chunk without emitting an extra
        # empty chunk on exact chunk_size boundaries.
        while len(self._buf) > self._chunk_size:
            chunk = bytes(self._buf[: self._chunk_size])
            del self._buf[: self._chunk_size]
            frame = encrypt_chunk(
                self._aesgcm,
                self._payload_hash,
                self._base_nonce,
                self._chunk_index,
                chunk,
                is_final=False,
            )
            self._out.write(frame)
            self._chunk_index += 1

        return len(data)

    def finalize(self) -> None:
        """Flush remaining buffered plaintext as the authenticated final chunk."""
        if self._finalized:
            return
        chunk = bytes(self._buf)
        self._buf.clear()
        frame = encrypt_chunk(
            self._aesgcm,
            self._payload_hash,
            self._base_nonce,
            self._chunk_index,
            chunk,
            is_final=True,
        )
        self._out.write(frame)
        self._chunk_index += 1
        self._finalized = True


class ChunkDecryptingReader(io.RawIOBase):
    """Streaming reader that decrypts and authenticates AES-256-GCM chunks on the fly."""

    def __init__(self, in_stream: BinaryIO, dek: bytes, header: VaultHeader) -> None:
        self._in = in_stream
        self._aesgcm = AESGCM(dek)
        self._payload_hash = header.payload_header_hash
        self._base_nonce = header.base_nonce
        self._chunk_size = header.chunk_size
        self._buf = bytearray()
        self._chunk_index = 0
        self._total_plaintext_bytes = 0
        self._saw_final = False
        self._checked_trailing = False

    @property
    def chunk_count(self) -> int:
        return self._chunk_index

    @property
    def total_plaintext_bytes(self) -> int:
        return self._total_plaintext_bytes

    def readable(self) -> bool:
        return True

    def _pull_next_chunk(self) -> bool:
        if self._saw_final:
            self._check_no_trailing()
            return False

        plaintext, is_final = read_and_decrypt_chunk(
            self._in,
            self._aesgcm,
            self._payload_hash,
            self._base_nonce,
            self._chunk_index,
            self._chunk_size,
        )
        self._chunk_index += 1
        self._total_plaintext_bytes += len(plaintext)
        self._buf.extend(plaintext)
        if is_final:
            self._saw_final = True
            self._check_no_trailing()
        return True

    def _check_no_trailing(self) -> None:
        if self._checked_trailing:
            return
        self._checked_trailing = True
        trailing = self._in.read(1)
        if trailing:
            raise VaultIntegrityError(
                "Unexpected trailing data found after the final authenticated chunk."
            )

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            while not self._saw_final:
                self._pull_next_chunk()
            self._check_no_trailing()
            data = bytes(self._buf)
            self._buf.clear()
            return data

        if size == 0:
            return b""

        while len(self._buf) < size and not self._saw_final:
            self._pull_next_chunk()

        data = bytes(self._buf[:size])
        del self._buf[:size]
        return data

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def finish(self) -> None:
        """Consume any remaining chunks and assert final-chunk & no-trailing-bytes."""
        while not self._saw_final:
            self._pull_next_chunk()
        self._check_no_trailing()


def _unlock_dek(
    header: VaultHeader,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
) -> bytes:
    if password is not None and recovery_key is not None:
        raise ValueError("Provide either password or recovery_key, not both.")
    if password is not None:
        return unwrap_dek_with_password(header, password)
    if recovery_key is not None:
        return unwrap_dek_with_recovery_key(header, recovery_key)
    raise ValueError("Either password or recovery_key must be provided.")


def _pack_folder_to_tar(source_dir: Path, out_fileobj: BinaryIO) -> None:
    """Pack `source_dir` contents into a streaming tar archive with relative POSIX paths."""
    source_root = source_dir.resolve()
    with tarfile.open(fileobj=out_fileobj, mode="w|") as tar:
        for dirpath, dirnames, filenames in os.walk(source_root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            current = Path(dirpath)
            rel_dir = current.relative_to(source_root)

            # Add subdirectories (ensures empty subdirectories are preserved).
            if rel_dir != Path("."):
                arcname = rel_dir.as_posix()
                info = tar.gettarinfo(str(current), arcname=arcname)
                tar.addfile(info)

            for fname in filenames:
                fpath = current / fname
                arcname = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
                info = tar.gettarinfo(str(fpath), arcname=arcname)
                if info.isreg():
                    with fpath.open("rb") as fobj:
                        tar.addfile(info, fobj)
                else:
                    tar.addfile(info)


def validate_tar_member(member: tarfile.TarInfo, dest_dir: Path) -> Path | None:
    """Validate a tar member against path traversal, absolute paths, and unsafe types.

    Returns the resolved target `Path` inside `dest_dir`, or `None` for a harmless `.` entry.
    Raises `UnsafeArchiveError` for any unsafe member.
    """
    name = member.name
    if not name:
        raise UnsafeArchiveError("Archive contains an entry with an empty filename.")
    if "\x00" in name:
        raise UnsafeArchiveError(f"Archive entry contains NUL byte: {name!r}")

    # Reject absolute POSIX or Windows paths, UNC paths, and drive letters.
    if name.startswith(("/", "\\")):
        raise UnsafeArchiveError(f"Archive entry uses an absolute path: {name!r}")
    if PurePosixPath(name).is_absolute() or PureWindowsPath(name).is_absolute():
        raise UnsafeArchiveError(f"Archive entry uses an absolute path: {name!r}")
    if PureWindowsPath(name).drive:
        raise UnsafeArchiveError(f"Archive entry contains a drive letter: {name!r}")

    # Split across both POSIX and Windows separators and reject any `..` traversal.
    normalized = name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UnsafeArchiveError(f"Archive entry attempts path traversal: {name!r}")
    if any(":" in p for p in parts[:1]):
        raise UnsafeArchiveError(f"Archive entry contains unsafe drive/stream syntax: {name!r}")

    if not parts:
        # Entry is just "." or "./"
        return None

    # Reject device nodes and FIFOs.
    if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
        raise UnsafeArchiveError(f"Archive entry has forbidden special file type: {name!r}")

    dest_resolved = dest_dir.resolve()
    target = (dest_resolved.joinpath(*parts)).resolve()
    if not target.is_relative_to(dest_resolved):
        raise UnsafeArchiveError(f"Archive entry escapes destination directory: {name!r}")

    # Validate symlink and hardlink targets as well.
    if member.issym() or member.islnk():
        linkname = member.linkname
        if not linkname or "\x00" in linkname:
            raise UnsafeArchiveError(f"Archive link has invalid target: {name!r} -> {linkname!r}")
        if (
            linkname.startswith(("/", "\\"))
            or PurePosixPath(linkname).is_absolute()
            or PureWindowsPath(linkname).is_absolute()
            or PureWindowsPath(linkname).drive
        ):
            raise UnsafeArchiveError(
                f"Archive link uses an absolute target: {name!r} -> {linkname!r}"
            )
        link_norm = linkname.replace("\\", "/")
        if member.issym():
            link_target = (target.parent / posixpath.normpath(link_norm)).resolve()
        else:
            link_parts = [p for p in link_norm.split("/") if p not in ("", ".")]
            if any(p == ".." for p in link_parts):
                raise UnsafeArchiveError(
                    f"Archive hardlink attempts path traversal: {name!r} -> {linkname!r}"
                )
            link_target = dest_resolved.joinpath(*link_parts).resolve()
        if not link_target.is_relative_to(dest_resolved):
            raise UnsafeArchiveError(
                f"Archive link escapes destination directory: {name!r} -> {linkname!r}"
            )

    return target


def _extract_tar_safely(in_fileobj: BinaryIO, dest_dir: Path) -> int:
    """Safely extract a streaming tar archive into `dest_dir`. Returns count of extracted files."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    files_extracted = 0

    with tarfile.open(fileobj=in_fileobj, mode="r|") as tar:
        for member in tar:
            target = validate_tar_member(member, dest_dir)
            if target is None:
                continue

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(member)
                if src is None:
                    raise UnsafeArchiveError(f"Unable to read regular file from archive: {member.name!r}")
                with src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=64 * 1024)
                # Apply safe permission bits (strip setuid/setgid/sticky) on POSIX.
                if os.name != "nt":
                    os.chmod(target, member.mode & 0o777)
                if member.mtime:
                    try:
                        os.utime(target, (member.mtime, member.mtime))
                    except OSError:
                        pass
                files_extracted += 1
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(member.linkname, target)
                files_extracted += 1
            elif member.islnk():
                target.parent.mkdir(parents=True, exist_ok=True)
                link_norm = member.linkname.replace("\\", "/")
                link_parts = [p for p in link_norm.split("/") if p not in ("", ".")]
                link_src = dest_dir.resolve().joinpath(*link_parts)
                if target.exists():
                    target.unlink()
                os.link(link_src, target)
                files_extracted += 1
            else:
                raise UnsafeArchiveError(f"Unsupported tar member type for {member.name!r}.")

    return files_extracted


def _verify_chunk_stream(stream: BinaryIO, header: VaultHeader, dek: bytes) -> VerifyResult:
    """Authenticate every chunk in `stream` without writing any plaintext to disk."""
    reader = ChunkDecryptingReader(stream, dek, header)
    while True:
        chunk = reader.read(header.chunk_size)
        if not chunk:
            break
    reader.finish()
    return VerifyResult(
        vault_id=header.vault_id,
        chunk_count=reader.chunk_count,
        total_plaintext_bytes=reader.total_plaintext_bytes,
    )


def encrypt_folder(
    source_dir: str | Path,
    output_path: str | Path,
    password: str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    argon2_params: Argon2Params | None = None,
    verify_after: bool = True,
) -> EncryptResult:
    """Encrypt `source_dir` into an authenticated `.pvault` file at `output_path`."""
    src = Path(source_dir)
    if not src.exists():
        raise FileNotFoundError(f"Source folder does not exist: {src}")
    if not src.is_dir():
        raise NotADirectoryError(f"Source path is not a directory: {src}")

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    dek = generate_dek()
    recovery_raw, recovery_key = generate_recovery_key()
    header = create_header(
        dek=dek,
        password=password,
        recovery_raw=recovery_raw,
        chunk_size=chunk_size,
        argon2_params=argon2_params,
    )

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".privvault-", suffix=".tmp", dir=str(out.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as f_out:
            write_header(f_out, header)
            writer = ChunkEncryptingWriter(f_out, dek, header)
            _pack_folder_to_tar(src, writer)
            writer.finalize()
            f_out.flush()
            os.fsync(f_out.fileno())

        verified = False
        if verify_after:
            verify_vault(tmp_path, password=password)
            verified = True

        os.replace(tmp_path, out)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return EncryptResult(
        vault_path=out,
        vault_id=header.vault_id,
        recovery_key=recovery_key,
        chunk_count=writer.chunk_count,
        total_plaintext_bytes=writer.total_plaintext_bytes,
        verified=verified,
    )


def verify_vault(
    vault_path: str | Path,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
) -> VerifyResult:
    """Verify vault header MAC and every chunk's AES-256-GCM tag without extracting to disk."""
    vpath = Path(vault_path)
    with vpath.open("rb") as f_in:
        header = read_header(f_in)
        dek = _unlock_dek(header, password=password, recovery_key=recovery_key)
        return _verify_chunk_stream(f_in, header, dek)


def decrypt_vault(
    vault_path: str | Path,
    output_dir: str | Path,
    *,
    password: str | None = None,
    recovery_key: str | None = None,
    force: bool = False,
) -> DecryptResult:
    """Authenticate and safely decrypt a `.pvault` file into `output_dir`."""
    vpath = Path(vault_path)
    out_dir = Path(output_dir)

    if out_dir.exists():
        if not out_dir.is_dir():
            raise FileExistsError(f"Output path exists and is not a directory: {out_dir}")
        if any(out_dir.iterdir()) and not force:
            raise FileExistsError(
                f"Output directory is not empty: {out_dir} (use --force to overwrite)."
            )

    with vpath.open("rb") as f_in:
        header = read_header(f_in)
        dek = _unlock_dek(header, password=password, recovery_key=recovery_key)
        payload_offset = f_in.tell()

        # Pass 1: Verify full chunk stream integrity before writing any plaintext to disk.
        verify_res = _verify_chunk_stream(f_in, header, dek)

        # Pass 2: Stream-decrypt and safely extract to a staging dir or target dir.
        f_in.seek(payload_offset)
        reader = ChunkDecryptingReader(f_in, dek, header)

        created_new = not out_dir.exists()
        try:
            files_extracted = _extract_tar_safely(reader, out_dir)
            reader.finish()
        except BaseException:
            if created_new and out_dir.exists():
                shutil.rmtree(out_dir, ignore_errors=True)
            raise

    return DecryptResult(
        output_dir=out_dir,
        vault_id=verify_res.vault_id,
        files_extracted=files_extracted,
        chunk_count=verify_res.chunk_count,
        total_plaintext_bytes=verify_res.total_plaintext_bytes,
    )


def change_password(
    vault_path: str | Path,
    new_password: str,
    *,
    current_password: str | None = None,
    recovery_key: str | None = None,
    argon2_params: Argon2Params | None = None,
) -> str:
    """Rewrap the DEK in Key Slot 1 with `new_password` without re-encrypting the payload.

    Returns the vault_id.
    """
    if not new_password:
        raise ValueError("New password must not be empty.")

    vpath = Path(vault_path)
    with vpath.open("rb") as f_in:
        header = read_header(f_in)
        dek = _unlock_dek(header, password=current_password, recovery_key=recovery_key)
        payload_offset = f_in.tell()

        # Preserve existing Argon2 parameters unless explicitly overridden.
        if argon2_params is None:
            old_slot = header.slots["password"]
            argon2_params = Argon2Params(
                memory_cost=int(old_slot["memory_cost"]),
                time_cost=int(old_slot["time_cost"]),
                parallelism=int(old_slot["parallelism"]),
            )

        new_slots = dict(header.slots)
        new_slots["password"] = build_password_slot(
            dek=dek,
            password=new_password,
            payload_header_hash=header.payload_header_hash,
            argon2_params=argon2_params,
        )
        new_header = serialize_header(header.version, header.payload, new_slots, dek)

        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=".privvault-passwd-", suffix=".tmp", dir=str(vpath.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(tmp_fd, "wb") as f_out:
                write_header(f_out, new_header)
                f_in.seek(payload_offset)
                shutil.copyfileobj(f_in, f_out, length=256 * 1024)
                f_out.flush()
                os.fsync(f_out.fileno())

            # Verify the updated vault unlocks with the new password and passes MAC checks.
            verify_vault(tmp_path, password=new_password)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    os.replace(tmp_path, vpath)
    return new_header.vault_id


def format_recovery_sheet(vault_path: Path, vault_id: str, recovery_key: str) -> str:
    """Format a human-readable, printable failover recovery sheet."""
    created_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return (
        "========================================================================\n"
        "                    PRIVVAULT FAILOVER RECOVERY SHEET                   \n"
        "========================================================================\n"
        f"Vault File : {vault_path.name}\n"
        f"Vault ID   : {vault_id}\n"
        f"Created    : {created_utc}\n"
        "------------------------------------------------------------------------\n"
        "RECOVERY KEY (keep offline in a secure location, e.g. password manager\n"
        "or printed in a locked safe - NEVER store next to the .pvault file):\n"
        "\n"
        f"    {recovery_key}\n"
        "\n"
        "------------------------------------------------------------------------\n"
        "RECOVERY COMMANDS:\n"
        f"  Interactive recovery : privvault recover {vault_path.name}\n"
        f"  Decrypt directly     : privvault decrypt {vault_path.name} --use-recovery\n"
        f"  Reset password       : privvault passwd {vault_path.name} --use-recovery\n"
        "========================================================================\n"
    )
