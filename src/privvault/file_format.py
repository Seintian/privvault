"""Per-file streaming AEAD binary format (`.pvf`) and crash-safe atomic in-place operations."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from privvault.errors import FormatError, IntegrityError
from privvault.path_safety import (
    TEMP_FILE_PREFIX,
    assert_within_vault,
    normalize_relative_path,
    place_file_no_overwrite,
    replace_file_safe,
    unlink_file_safe,
    validate_safe_filename,
    validate_safe_relative_path,
)
from privvault.secret import SecretBytes
from privvault.strategies.cipher import (
    MAX_CHUNK_SIZE,
    NONCE_SIZE,
    CipherStrategy,
    read_exact,
)
from privvault.strategies.kdf import SALT_SIZE
from privvault.strategies.naming import NamingStrategy

PVF_MAGIC = b"PVF2"
PVF_VERSION = 2
SUBKEY_SIZE = 32  # 256-bit
FILE_HKDF_INFO = b"privvault-file-v2"
MAX_ENC_META_SIZE = 64 * 1024  # 64 KiB cap for encrypted filename/path metadata

# Fixed header layout:
# magic(4s), version(H), file_salt(16s), meta_nonce(12s), base_nonce(12s),
# chunk_size(I), enc_meta_len(I)
_FILE_HEADER_STRUCT = struct.Struct(">4sH16s12s12sII")


@dataclass(frozen=True, slots=True)
class EncryptedFileHeader:
    """Parsed `.pvf` binary file header."""

    version: int
    file_salt: bytes
    meta_nonce: bytes
    base_nonce: bytes
    chunk_size: int
    enc_meta: bytes
    fixed_header_bytes: bytes

    @property
    def header_hash(self) -> bytes:
        """SHA-256 over the entire binary header (fixed prefix + encrypted metadata)."""
        return hashlib.sha256(self.fixed_header_bytes + self.enc_meta).digest()


@dataclass(frozen=True, slots=True)
class FileMetadata:
    """Authenticated original file metadata stored inside a `.pvf` header."""

    name: str
    rel_path: str


@dataclass(frozen=True, slots=True)
class FileOpResult:
    """Result summary for an individual file encrypt/decrypt/verify operation."""

    source_path: Path
    target_path: Path
    chunk_count: int
    plaintext_bytes: int


def derive_file_subkey(dek: SecretBytes, file_salt: bytes) -> SecretBytes:
    """Derive a unique per-file 256-bit subkey via HKDF-SHA256."""
    if len(file_salt) != SALT_SIZE:
        raise FormatError(f"Invalid file salt length: {len(file_salt)}.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=SUBKEY_SIZE,
        salt=file_salt,
        info=FILE_HKDF_INFO,
    )
    return SecretBytes(hkdf.derive(dek.expose()))


def _meta_aad(fixed_header_prefix: bytes) -> bytes:
    """Build AAD for the encrypted metadata block (binds magic, version, salt, nonces, chunk)."""
    return b"privvault:v2:file-meta" + fixed_header_prefix


def read_file_header(stream: BinaryIO) -> EncryptedFileHeader:
    """Read and structurally parse a `.pvf` header from `stream`."""
    fixed = read_exact(stream, _FILE_HEADER_STRUCT.size)
    if len(fixed) < _FILE_HEADER_STRUCT.size:
        raise FormatError("File is too short to be a valid privvault `.pvf` file.")

    magic, version, file_salt, meta_nonce, base_nonce, chunk_size, enc_meta_len = (
        _FILE_HEADER_STRUCT.unpack(fixed)
    )
    if magic != PVF_MAGIC:
        raise FormatError("Invalid `.pvf` magic bytes.")
    if version != PVF_VERSION:
        raise FormatError(f"Unsupported `.pvf` format version: {version}.")
    if chunk_size == 0 or chunk_size > MAX_CHUNK_SIZE:
        raise FormatError(f"Invalid `.pvf` chunk_size: {chunk_size}.")
    if enc_meta_len == 0 or enc_meta_len > MAX_ENC_META_SIZE:
        raise FormatError(f"Invalid `.pvf` encrypted metadata length: {enc_meta_len}.")

    enc_meta = read_exact(stream, enc_meta_len)
    if len(enc_meta) < enc_meta_len:
        raise IntegrityError("Truncated `.pvf` encrypted metadata header.")

    return EncryptedFileHeader(
        version=version,
        file_salt=file_salt,
        meta_nonce=meta_nonce,
        base_nonce=base_nonce,
        chunk_size=chunk_size,
        enc_meta=enc_meta,
        fixed_header_bytes=fixed,
    )


def _decrypt_and_validate_metadata(
    header: EncryptedFileHeader,
    subkey: SecretBytes,
    vault_root: Path,
    *,
    enc_path: Path | None = None,
    root_resolved: Path | None = None,
) -> FileMetadata:
    """Decrypt `.pvf` metadata and strictly validate restored filename and relative path."""
    aad = _meta_aad(header.fixed_header_bytes)
    try:
        raw_meta = AESGCM(subkey.expose()).decrypt(header.meta_nonce, header.enc_meta, aad)
    except InvalidTag as exc:
        raise IntegrityError(
            "File metadata authentication failed. File header may be corrupted or wrong key."
        ) from exc

    try:
        parsed = json.loads(raw_meta.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Metadata JSON root must be an object.")
        name = parsed["name"]
        rel_path = parsed["rel_path"]
        if not isinstance(name, str) or not isinstance(rel_path, str):
            raise ValueError("Metadata 'name' and 'rel_path' must be strings.")
    except Exception as exc:
        raise FormatError("Malformed decrypted file metadata JSON.") from exc

    safe_name = validate_safe_filename(name)
    normalized_rel_path = normalize_relative_path(rel_path)
    if PurePosixPath(normalized_rel_path).name != safe_name:
        raise FormatError(
            f"Inconsistent `.pvf` metadata: name {safe_name!r} does not match "
            f"rel_path basename {PurePosixPath(normalized_rel_path).name!r}."
        )
    resolved_root = root_resolved if root_resolved is not None else vault_root.resolve()
    validate_safe_relative_path(normalized_rel_path, vault_root, root_resolved=resolved_root)

    if enc_path is not None:
        rel_parent = PurePosixPath(normalized_rel_path).parent
        expected_parent = (
            resolved_root if str(rel_parent) == "." else resolved_root.joinpath(*rel_parent.parts)
        ).resolve()
        actual_parent = enc_path.parent.resolve()
        if actual_parent != expected_parent:
            raise IntegrityError(
                f"Encrypted file '{enc_path.name}' appears to have been relocated inside the vault "
                f"(expected directory '{rel_parent.as_posix()}')."
            )

    return FileMetadata(name=safe_name, rel_path=normalized_rel_path)


def encrypt_file_in_place(
    file_path: Path,
    vault_root: Path,
    dek: SecretBytes,
    cipher: CipherStrategy,
    naming: NamingStrategy,
    *,
    root_resolved: Path | None = None,
) -> FileOpResult:
    """Encrypt a single regular file in-place using crash-safe atomic temp replacement."""
    resolved_root = root_resolved if root_resolved is not None else vault_root.resolve()
    file_resolved = assert_within_vault(file_path, vault_root, root_resolved=resolved_root)
    rel_path = normalize_relative_path(file_resolved.relative_to(resolved_root).as_posix())
    original_name = validate_safe_filename(file_path.name)

    file_salt = os.urandom(SALT_SIZE)
    meta_nonce = os.urandom(NONCE_SIZE)
    base_nonce = os.urandom(NONCE_SIZE)

    meta_json = json.dumps(
        {"name": original_name, "rel_path": rel_path},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    # AES-256-GCM ciphertext length is always plaintext length + 16-byte tag.
    enc_meta_len = len(meta_json) + 16
    fixed_header = _FILE_HEADER_STRUCT.pack(
        PVF_MAGIC,
        PVF_VERSION,
        file_salt,
        meta_nonce,
        base_nonce,
        cipher.chunk_size,
        enc_meta_len,
    )

    with derive_file_subkey(dek, file_salt) as subkey:
        enc_meta = AESGCM(subkey.expose()).encrypt(meta_nonce, meta_json, _meta_aad(fixed_header))
        header_hash = hashlib.sha256(fixed_header + enc_meta).digest()

        target_name = naming.encrypted_name(original_name)
        target_path = file_path.parent / target_name
        if naming.mode == "obfuscated":
            # Ensure obfuscated name doesn't accidentally collide with an existing file.
            while target_path.exists():
                target_name = naming.encrypted_name(original_name)
                target_path = file_path.parent / target_name
        elif target_path.exists():
            raise FileExistsError(
                f"Refusing to overwrite existing encrypted file during encrypt: {target_path}"
            )

        tmp_fd, tmp_name = tempfile.mkstemp(prefix=TEMP_FILE_PREFIX, dir=str(file_path.parent))
        tmp_path = Path(tmp_name)
        try:
            try:
                f_out = os.fdopen(tmp_fd, "wb")
            except BaseException:
                os.close(tmp_fd)
                raise
            with f_out, file_path.open("rb") as f_in:
                f_out.write(fixed_header)
                f_out.write(enc_meta)
                stats = cipher.encrypt_stream(f_in, f_out, subkey.expose(), header_hash, base_nonce)
                f_out.flush()
                os.fsync(f_out.fileno())

            # Atomically move encrypted file into place without overwriting an existing target.
            place_file_no_overwrite(tmp_path, target_path)
        except BaseException:
            with contextlib.suppress(OSError):
                unlink_file_safe(tmp_path, missing_ok=True)
            raise

    unlink_file_safe(file_path)
    return FileOpResult(
        source_path=file_path,
        target_path=target_path,
        chunk_count=stats.chunk_count,
        plaintext_bytes=stats.total_plaintext_bytes,
    )


def decrypt_file_in_place(
    enc_path: Path,
    vault_root: Path,
    dek: SecretBytes,
    cipher: CipherStrategy,
    naming: NamingStrategy,
    *,
    root_resolved: Path | None = None,
) -> FileOpResult:
    """Authenticate and decrypt a single `.pvf` file in-place via atomic temp replacement.

    All metadata and chunk authentication tags are verified BEFORE the plaintext file
    replaces the encrypted file on disk. On any failure, `enc_path` is left untouched.
    """
    tmp_path: Path | None = None
    try:
        with enc_path.open("rb") as f_in:
            header = read_file_header(f_in)
            with derive_file_subkey(dek, header.file_salt) as subkey:
                meta = _decrypt_and_validate_metadata(
                    header,
                    subkey,
                    vault_root,
                    enc_path=enc_path,
                    root_resolved=root_resolved,
                )
                restored_name = naming.resolve_decrypted_name(enc_path.name, meta.name)
                target_path = enc_path.parent / restored_name
                if target_path != enc_path and target_path.exists():
                    raise FileExistsError(
                        f"Refusing to overwrite existing file during decrypt: {target_path}"
                    )

                tmp_fd, tmp_name = tempfile.mkstemp(
                    prefix=TEMP_FILE_PREFIX, dir=str(enc_path.parent)
                )
                tmp_path = Path(tmp_name)
                try:
                    f_out = os.fdopen(tmp_fd, "wb")
                except BaseException:
                    os.close(tmp_fd)
                    raise
                with f_out:
                    stats = cipher.decrypt_stream(
                        f_in,
                        f_out,
                        subkey.expose(),
                        header.header_hash,
                        header.base_nonce,
                        max_chunk_size=header.chunk_size,
                    )
                    f_out.flush()
                    os.fsync(f_out.fileno())

        # Only reached after every chunk's AEAD tag and EOF check succeeded!
        if target_path == enc_path:
            replace_file_safe(tmp_path, target_path)
        else:
            place_file_no_overwrite(tmp_path, target_path)
        tmp_path = None
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                unlink_file_safe(tmp_path, missing_ok=True)
        raise

    unlink_file_safe(enc_path)
    return FileOpResult(
        source_path=enc_path,
        target_path=target_path,
        chunk_count=stats.chunk_count,
        plaintext_bytes=stats.total_plaintext_bytes,
    )


def verify_encrypted_file(
    enc_path: Path,
    vault_root: Path,
    dek: SecretBytes,
    cipher: CipherStrategy,
    *,
    root_resolved: Path | None = None,
) -> FileOpResult:
    """Verify a `.pvf` file's header, metadata, and every chunk's AEAD tag without writing disk."""
    with enc_path.open("rb") as f_in:
        header = read_file_header(f_in)
        with derive_file_subkey(dek, header.file_salt) as subkey:
            meta = _decrypt_and_validate_metadata(
                header,
                subkey,
                vault_root,
                enc_path=enc_path,
                root_resolved=root_resolved,
            )
            stats = cipher.decrypt_stream(
                f_in,
                None,
                subkey.expose(),
                header.header_hash,
                header.base_nonce,
                max_chunk_size=header.chunk_size,
            )

    return FileOpResult(
        source_path=enc_path,
        target_path=enc_path.parent / meta.name,
        chunk_count=stats.chunk_count,
        plaintext_bytes=stats.total_plaintext_bytes,
    )
