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
_PREALLOC_BUFFER_THRESHOLD = 256 * 1024  # 256 KiB cap for per-stream double-buffering
NONCE_SIZE = 12  # 96-bit AES-GCM nonce
GCM_TAG_SIZE = 16  # 128-bit AES-GCM tag

CHUNK_FLAG_INTERMEDIATE = 0x00
CHUNK_FLAG_FINAL = 0x01

_CHUNK_HEADER_STRUCT = struct.Struct(">IB")  # plaintext_len (u32), flags (u8)
_CHUNK_AAD_TAIL_STRUCT = struct.Struct(">QBI")  # chunk_index (u64), flags (u8), pt_len (u32)
_CHUNK_AAD_PREFIX = b"privvault:v2:chunk"


@dataclass(frozen=True, slots=True)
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
    base_low = int.from_bytes(base_nonce[4:], "big")
    return base_nonce[:4] + (base_low ^ chunk_index).to_bytes(8, "big")


def build_chunk_aad(
    header_hash: bytes,
    chunk_index: int,
    is_final: bool,
    plaintext_len: int,
) -> bytes:
    """Build AAD binding header hash, chunk index, final-chunk flag, and plaintext length."""
    # Branchless flag encoding: CHUNK_FLAG_INTERMEDIATE == 0x00, CHUNK_FLAG_FINAL == 0x01.
    flags = int(is_final)
    return (
        _CHUNK_AAD_PREFIX
        + header_hash
        + _CHUNK_AAD_TAIL_STRUCT.pack(chunk_index, flags, plaintext_len)
    )


def read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read up to `n` bytes, looping until `n` bytes are read or EOF is reached."""
    data = stream.read(n)
    if len(data) == n or not data:
        return data
    chunks: list[bytes] = [data]
    remaining = n - len(data)
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


_read_exact = read_exact


def _read_exact_into(stream: BinaryIO, buf: bytearray) -> int:
    """Fill `buf` from `stream` using zero-copy `readinto` when available, returning bytes read."""
    readinto = getattr(stream, "readinto", None)
    if readinto is None:
        data = read_exact(stream, len(buf))
        n = len(data)
        buf[:n] = data
        return n

    view = memoryview(buf)
    total = 0
    size = len(buf)
    while total < size:
        n_read = readinto(view[total:])
        if not n_read:
            break
        total += n_read
    return total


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
        if len(base_nonce) != NONCE_SIZE:
            raise IntegrityError(f"Invalid base nonce length: {len(base_nonce)}.")
        aesgcm = AESGCM(key)
        base_prefix = base_nonce[:4]
        base_low = int.from_bytes(base_nonce[4:], "big")
        aad_prefix = _CHUNK_AAD_PREFIX + header_hash
        chunk_index = 0
        total_plaintext = 0

        # Double-buffered preallocated bytearrays + zero-copy memoryview slices eliminate
        # per-chunk bytes allocations for standard chunk sizes, while large chunk sizes
        # (>256 KiB) stream via read_exact to avoid multi-MiB allocations on tiny files.
        if self._chunk_size <= _PREALLOC_BUFFER_THRESHOLD:
            cur_buf = bytearray(self._chunk_size)
            nxt_buf = bytearray(self._chunk_size)
            cur_view = memoryview(cur_buf)
            nxt_view = memoryview(nxt_buf)

            cur_len = _read_exact_into(in_stream, cur_buf)
            if cur_len == 0:
                self._write_chunk(
                    out_stream,
                    aesgcm,
                    aad_prefix,
                    base_prefix,
                    base_low,
                    chunk_index,
                    b"",
                    is_final=True,
                )
                return CipherStats(chunk_count=1, total_plaintext_bytes=0)

            while True:
                nxt_len = _read_exact_into(in_stream, nxt_buf)
                is_final = nxt_len == 0
                self._write_chunk(
                    out_stream,
                    aesgcm,
                    aad_prefix,
                    base_prefix,
                    base_low,
                    chunk_index,
                    cur_view[:cur_len],
                    is_final=is_final,
                )
                total_plaintext += cur_len
                chunk_index += 1
                if is_final:
                    break
                cur_buf, nxt_buf = nxt_buf, cur_buf
                cur_view, nxt_view = nxt_view, cur_view
                cur_len = nxt_len

            return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)

        current = read_exact(in_stream, self._chunk_size)
        if not current:
            self._write_chunk(
                out_stream,
                aesgcm,
                aad_prefix,
                base_prefix,
                base_low,
                chunk_index,
                b"",
                is_final=True,
            )
            return CipherStats(chunk_count=1, total_plaintext_bytes=0)

        while True:
            nxt = read_exact(in_stream, self._chunk_size)
            is_final = len(nxt) == 0
            self._write_chunk(
                out_stream,
                aesgcm,
                aad_prefix,
                base_prefix,
                base_low,
                chunk_index,
                current,
                is_final=is_final,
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
        if len(base_nonce) != NONCE_SIZE:
            raise IntegrityError(f"Invalid base nonce length: {len(base_nonce)}.")
        aesgcm = AESGCM(key)
        base_prefix = base_nonce[:4]
        base_low = int.from_bytes(base_nonce[4:], "big")
        aad_prefix = _CHUNK_AAD_PREFIX + header_hash
        limit = max_chunk_size if max_chunk_size is not None else self._chunk_size
        chunk_index = 0
        total_plaintext = 0

        while True:
            frame_header = read_exact(in_stream, _CHUNK_HEADER_STRUCT.size)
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
            ciphertext = read_exact(in_stream, expected_ct_len)
            if len(ciphertext) < expected_ct_len:
                raise IntegrityError(
                    f"Encrypted stream truncated inside chunk {chunk_index} "
                    f"(expected {expected_ct_len} bytes, got {len(ciphertext)})."
                )

            is_final = flags == CHUNK_FLAG_FINAL
            nonce = base_prefix + (base_low ^ chunk_index).to_bytes(8, "big")
            aad = aad_prefix + _CHUNK_AAD_TAIL_STRUCT.pack(chunk_index, flags, pt_len)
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
        aad_prefix: bytes,
        base_prefix: bytes,
        base_low: int,
        chunk_index: int,
        plaintext: bytes | memoryview,
        *,
        is_final: bool,
    ) -> None:
        flags = int(is_final)
        pt_len = len(plaintext)
        nonce = base_prefix + (base_low ^ chunk_index).to_bytes(8, "big")
        aad = aad_prefix + _CHUNK_AAD_TAIL_STRUCT.pack(chunk_index, flags, pt_len)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        out_stream.write(_CHUNK_HEADER_STRUCT.pack(pt_len, flags))
        out_stream.write(ciphertext)
