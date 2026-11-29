"""Streaming AEAD chunk cipher strategy."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from privvault.errors import IntegrityError

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB
NONCE_SIZE = 12  # 96-bit AES-GCM nonce
GCM_TAG_SIZE = 16  # 128-bit AES-GCM tag

CHUNK_FLAG_INTERMEDIATE = 0x00
CHUNK_FLAG_FINAL = 0x01

_CHUNK_HEADER_STRUCT = struct.Struct(">IB")  # plaintext_len (u32), flags (u8)


@dataclass(frozen=True)
class CipherStats:
    """Summary statistics for a streaming encrypt or decrypt operation."""

    chunk_count: int
    total_plaintext_bytes: int


@runtime_checkable
class CipherStrategy(Protocol):
    """Strategy interface for streaming authenticated chunk encryption and decryption."""

    @property
    def name(self) -> str:
        """Canonical cipher name."""
        ...

    @property
    def chunk_size(self) -> int:
        """Plaintext chunk size in bytes."""
        ...

    def encrypt_stream(
        self,
        in_stream: BinaryIO,
        out_stream: BinaryIO,
        key: bytes,
        header_hash: bytes,
        base_nonce: bytes,
    ) -> CipherStats:
        """Encrypt `in_stream` into `out_stream` in authenticated chunks."""
        ...

    def decrypt_stream(
        self,
        in_stream: BinaryIO,
        out_stream: BinaryIO | None,
        key: bytes,
        header_hash: bytes,
        base_nonce: bytes,
        *,
        max_chunk_size: int | None = None,
    ) -> CipherStats:
        """Decrypt and authenticate `in_stream`, optionally writing plaintext to `out_stream`."""
        ...


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit nonce for chunk `chunk_index` via base_nonce XOR chunk_index."""
    if len(base_nonce) != NONCE_SIZE:
        raise IntegrityError(f"Invalid base nonce length: {len(base_nonce)}.")
    if chunk_index < 0 or chunk_index >= (1 << 64):
        raise IntegrityError("Chunk index out of 64-bit range.")
    counter_bytes = b"\x00\x00\x00\x00" + chunk_index.to_bytes(8, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, counter_bytes, strict=True))


def build_chunk_aad(
    header_hash: bytes,
    chunk_index: int,
    is_final: bool,
    plaintext_len: int,
) -> bytes:
    """Build AAD binding header hash, chunk index, final-chunk flag, and plaintext length."""
    flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
    return (
        b"privvault:v2:chunk"
        + header_hash
        + chunk_index.to_bytes(8, "big")
        + bytes([flags])
        + plaintext_len.to_bytes(4, "big")
    )


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read up to `n` bytes, looping until `n` bytes are read or EOF is reached."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = stream.read(remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


class Aes256GcmChunkCipher:
    """Streaming AES-256-GCM chunked AEAD cipher strategy (default 64 KiB chunks)."""

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
            raise ValueError(f"chunk_size must be between 1 and {MAX_CHUNK_SIZE}.")
        self._chunk_size = chunk_size

    @property
    def name(self) -> str:
        return "aes-256-gcm-chunk"

    @property
    def chunk_size(self) -> int:
        return self._chunk_size

    def encrypt_stream(
        self,
        in_stream: BinaryIO,
        out_stream: BinaryIO,
        key: bytes,
        header_hash: bytes,
        base_nonce: bytes,
    ) -> CipherStats:
        aesgcm = AESGCM(key)
        chunk_index = 0
        total_plaintext = 0

        # Read one chunk ahead so we know whether the current chunk is the final chunk
        # without emitting a redundant empty trailing chunk on exact boundaries.
        current = _read_exact(in_stream, self._chunk_size)
        if not current:
            # Empty file: emit a single authenticated empty final chunk.
            self._write_chunk(
                out_stream, aesgcm, header_hash, base_nonce, chunk_index, b"", is_final=True
            )
            return CipherStats(chunk_count=1, total_plaintext_bytes=0)

        while True:
            nxt = _read_exact(in_stream, self._chunk_size)
            is_final = len(nxt) == 0
            self._write_chunk(
                out_stream, aesgcm, header_hash, base_nonce, chunk_index, current, is_final=is_final
            )
            total_plaintext += len(current)
            chunk_index += 1
            if is_final:
                break
            current = nxt

        return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)

    def decrypt_stream(
        self,
        in_stream: BinaryIO,
        out_stream: BinaryIO | None,
        key: bytes,
        header_hash: bytes,
        base_nonce: bytes,
        *,
        max_chunk_size: int | None = None,
    ) -> CipherStats:
        aesgcm = AESGCM(key)
        limit = max_chunk_size if max_chunk_size is not None else self._chunk_size
        chunk_index = 0
        total_plaintext = 0

        while True:
            frame_header = _read_exact(in_stream, _CHUNK_HEADER_STRUCT.size)
            if len(frame_header) == 0:
                raise IntegrityError(
                    f"Encrypted stream truncated before final chunk (expected chunk {chunk_index})."
                )
            if len(frame_header) < _CHUNK_HEADER_STRUCT.size:
                raise IntegrityError(f"Truncated chunk header at chunk {chunk_index}.")

            pt_len, flags = _CHUNK_HEADER_STRUCT.unpack(frame_header)
            if flags not in (CHUNK_FLAG_INTERMEDIATE, CHUNK_FLAG_FINAL):
                raise IntegrityError(f"Invalid chunk flags 0x{flags:02x} at chunk {chunk_index}.")
            if pt_len > limit:
                raise IntegrityError(
                    f"Chunk {chunk_index} length {pt_len} exceeds max chunk size {limit}."
                )

            expected_ct_len = pt_len + GCM_TAG_SIZE
            ciphertext = _read_exact(in_stream, expected_ct_len)
            if len(ciphertext) < expected_ct_len:
                raise IntegrityError(
                    f"Encrypted stream truncated inside chunk {chunk_index} "
                    f"(expected {expected_ct_len} bytes, got {len(ciphertext)})."
                )

            is_final = flags == CHUNK_FLAG_FINAL
            nonce = derive_chunk_nonce(base_nonce, chunk_index)
            aad = build_chunk_aad(header_hash, chunk_index, is_final, pt_len)
            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
            except InvalidTag as exc:
                raise IntegrityError(
                    f"Authentication tag mismatch at chunk {chunk_index}. "
                    "File data may be corrupted, tampered, or reordered."
                ) from exc

            if out_stream is not None and plaintext:
                out_stream.write(plaintext)

            total_plaintext += len(plaintext)
            chunk_index += 1

            if is_final:
                trailing = in_stream.read(1)
                if trailing:
                    raise IntegrityError(
                        "Unexpected trailing bytes found after final authenticated chunk."
                    )
                break

        return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)

    @staticmethod
    def _write_chunk(
        out_stream: BinaryIO,
        aesgcm: AESGCM,
        header_hash: bytes,
        base_nonce: bytes,
        chunk_index: int,
        plaintext: bytes,
        *,
        is_final: bool,
    ) -> None:
        flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
        nonce = derive_chunk_nonce(base_nonce, chunk_index)
        aad = build_chunk_aad(header_hash, chunk_index, is_final, len(plaintext))
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        out_stream.write(_CHUNK_HEADER_STRUCT.pack(len(plaintext), flags))
        out_stream.write(ciphertext)
