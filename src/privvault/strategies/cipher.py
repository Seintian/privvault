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
_CHUNK_AAD_TAIL_STRUCT = struct.Struct(">QBI")  # chunk_index (u64), flags (u8), pt_len (u32)
_NONCE_LOW_STRUCT = struct.Struct(">Q")  # lower 64 bits of 96-bit nonce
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
    flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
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


def _zeroize_buffer(buf: bytearray) -> None:
    """Overwrite every byte of a mutable buffer with zeros."""
    if buf:
        buf[:] = bytes(len(buf))


def read_exact_into(stream: BinaryIO, target: memoryview) -> int:
    """Fill `target` up to `len(target)` bytes, returning total bytes read before EOF."""
    needed = len(target)
    if needed == 0:
        return 0
    readinto = getattr(stream, "readinto", None)
    total = 0
    if callable(readinto):
        while total < needed:
            n = readinto(target[total:])
            if n is None:
                raise BlockingIOError("Non-blocking stream returned None from readinto().")
            n_int = int(n)
            if n_int == 0:
                break
            total += n_int
        return total

    while total < needed:
        chunk = stream.read(needed - total)
        if not chunk:
            break
        chunk_len = len(chunk)
        target[total : total + chunk_len] = chunk
        total += chunk_len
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
        base_low = int.from_bytes(base_nonce[4:], "big")
        nonce_buf = bytearray(base_nonce)
        aad_prefix = _CHUNK_AAD_PREFIX + header_hash
        aad_tail_offset = len(aad_prefix)
        aad_buf = bytearray(aad_tail_offset + _CHUNK_AAD_TAIL_STRUCT.size)
        aad_buf[:aad_tail_offset] = aad_prefix

        header_size = _CHUNK_HEADER_STRUCT.size
        frame_buf = bytearray(header_size + self._chunk_size + GCM_TAG_SIZE)
        in_buf_a = bytearray(self._chunk_size)
        in_buf_b = bytearray(self._chunk_size)

        frame_view = memoryview(frame_buf)
        cur_view = memoryview(in_buf_a)
        nxt_view = memoryview(in_buf_b)
        chunk_index = 0
        total_plaintext = 0

        try:
            # Read one chunk ahead so we know whether the current chunk is the final chunk
            # without emitting a redundant empty trailing chunk on exact boundaries.
            cur_len = read_exact_into(in_stream, cur_view)
            if cur_len == 0:
                self._write_chunk_into(
                    out_stream,
                    aesgcm,
                    nonce_buf,
                    base_low,
                    aad_buf,
                    aad_tail_offset,
                    frame_buf,
                    frame_view,
                    chunk_index,
                    cur_view[:0],
                    is_final=True,
                )
                return CipherStats(chunk_count=1, total_plaintext_bytes=0)

            while True:
                nxt_len = read_exact_into(in_stream, nxt_view)
                is_final = nxt_len == 0
                self._write_chunk_into(
                    out_stream,
                    aesgcm,
                    nonce_buf,
                    base_low,
                    aad_buf,
                    aad_tail_offset,
                    frame_buf,
                    frame_view,
                    chunk_index,
                    cur_view[:cur_len],
                    is_final=is_final,
                )
                total_plaintext += cur_len
                chunk_index += 1
                if is_final:
                    break
                cur_view, nxt_view = nxt_view, cur_view
                cur_len = nxt_len

            return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)
        finally:
            frame_view.release()
            cur_view.release()
            nxt_view.release()
            _zeroize_buffer(in_buf_a)
            _zeroize_buffer(in_buf_b)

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
        base_low = int.from_bytes(base_nonce[4:], "big")
        nonce_buf = bytearray(base_nonce)
        aad_prefix = _CHUNK_AAD_PREFIX + header_hash
        aad_tail_offset = len(aad_prefix)
        aad_buf = bytearray(aad_tail_offset + _CHUNK_AAD_TAIL_STRUCT.size)
        aad_buf[:aad_tail_offset] = aad_prefix

        limit = max_chunk_size if max_chunk_size is not None else self._chunk_size
        if limit <= 0 or limit > MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be between 1 and {MAX_CHUNK_SIZE}.")
        header_buf = bytearray(_CHUNK_HEADER_STRUCT.size)
        header_view = memoryview(header_buf)
        ct_buf = bytearray()
        ct_view = memoryview(ct_buf)
        pt_buf = bytearray()
        pt_view = memoryview(pt_buf)
        chunk_index = 0
        total_plaintext = 0

        try:
            while True:
                hdr_len = read_exact_into(in_stream, header_view)
                if hdr_len == 0:
                    raise IntegrityError(
                        "Encrypted stream truncated before final chunk "
                        f"(expected chunk {chunk_index})."
                    )
                if hdr_len < _CHUNK_HEADER_STRUCT.size:
                    raise IntegrityError(f"Truncated chunk header at chunk {chunk_index}.")

                pt_len, flags = _CHUNK_HEADER_STRUCT.unpack_from(header_buf, 0)
                if flags not in (CHUNK_FLAG_INTERMEDIATE, CHUNK_FLAG_FINAL):
                    raise IntegrityError(
                        f"Invalid chunk flags 0x{flags:02x} at chunk {chunk_index}."
                    )
                if pt_len > limit:
                    raise IntegrityError(
                        f"Chunk {chunk_index} length {pt_len} exceeds max chunk size {limit}."
                    )

                expected_ct_len = pt_len + GCM_TAG_SIZE
                if len(ct_buf) < expected_ct_len:
                    ct_view.release()
                    ct_buf = bytearray(expected_ct_len)
                    ct_view = memoryview(ct_buf)

                ct_read = read_exact_into(in_stream, ct_view[:expected_ct_len])
                if ct_read < expected_ct_len:
                    raise IntegrityError(
                        f"Encrypted stream truncated inside chunk {chunk_index} "
                        f"(expected {expected_ct_len} bytes, got {ct_read})."
                    )

                if len(pt_buf) < pt_len:
                    pt_view.release()
                    _zeroize_buffer(pt_buf)
                    pt_buf = bytearray(pt_len)
                    pt_view = memoryview(pt_buf)

                is_final = flags == CHUNK_FLAG_FINAL
                _NONCE_LOW_STRUCT.pack_into(nonce_buf, 4, base_low ^ chunk_index)
                _CHUNK_AAD_TAIL_STRUCT.pack_into(
                    aad_buf, aad_tail_offset, chunk_index, flags, pt_len
                )
                try:
                    aesgcm.decrypt_into(
                        nonce_buf,
                        ct_view[:expected_ct_len],
                        aad_buf,
                        pt_view[:pt_len],
                    )
                except InvalidTag as exc:
                    raise IntegrityError(
                        f"Authentication tag mismatch at chunk {chunk_index}. "
                        "File data may be corrupted, tampered, or reordered."
                    ) from exc

                if out_stream is not None and pt_len > 0:
                    out_stream.write(pt_view[:pt_len])

                total_plaintext += pt_len
                chunk_index += 1

                if is_final:
                    trailing = in_stream.read(1)
                    if trailing:
                        raise IntegrityError(
                            "Unexpected trailing bytes found after final authenticated chunk."
                        )
                    break

            return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)
        finally:
            header_view.release()
            ct_view.release()
            pt_view.release()
            _zeroize_buffer(pt_buf)

    def rekey_stream(
        self,
        in_stream: BinaryIO,
        out_stream: BinaryIO,
        old_key: bytes,
        old_header_hash: bytes,
        old_base_nonce: bytes,
        new_key: bytes,
        new_header_hash: bytes,
        new_base_nonce: bytes,
        *,
        max_chunk_size: int | None = None,
    ) -> CipherStats:
        """Stream-rekey chunks directly from `old_key` to `new_key` in RAM (O(chunk_size))."""
        if len(old_base_nonce) != NONCE_SIZE or len(new_base_nonce) != NONCE_SIZE:
            raise IntegrityError("Invalid base nonce length for stream rekey.")
        limit = max_chunk_size if max_chunk_size is not None else self._chunk_size
        if limit <= 0 or limit > MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be between 1 and {MAX_CHUNK_SIZE}.")

        old_aesgcm = AESGCM(old_key)
        new_aesgcm = AESGCM(new_key)
        old_base_low = int.from_bytes(old_base_nonce[4:], "big")
        new_base_low = int.from_bytes(new_base_nonce[4:], "big")
        old_nonce_buf = bytearray(old_base_nonce)
        new_nonce_buf = bytearray(new_base_nonce)

        old_aad_prefix = _CHUNK_AAD_PREFIX + old_header_hash
        old_aad_offset = len(old_aad_prefix)
        old_aad_buf = bytearray(old_aad_offset + _CHUNK_AAD_TAIL_STRUCT.size)
        old_aad_buf[:old_aad_offset] = old_aad_prefix

        new_aad_prefix = _CHUNK_AAD_PREFIX + new_header_hash
        new_aad_offset = len(new_aad_prefix)
        new_aad_buf = bytearray(new_aad_offset + _CHUNK_AAD_TAIL_STRUCT.size)
        new_aad_buf[:new_aad_offset] = new_aad_prefix

        header_size = _CHUNK_HEADER_STRUCT.size
        header_buf = bytearray(header_size)
        header_view = memoryview(header_buf)
        ct_buf = bytearray()
        ct_view = memoryview(ct_buf)
        pt_buf = bytearray()
        pt_view = memoryview(pt_buf)
        frame_buf = bytearray()
        frame_view = memoryview(frame_buf)
        chunk_index = 0
        total_plaintext = 0

        try:
            while True:
                hdr_len = read_exact_into(in_stream, header_view)
                if hdr_len == 0:
                    raise IntegrityError(
                        "Encrypted stream truncated before final chunk "
                        f"(expected chunk {chunk_index})."
                    )
                if hdr_len < header_size:
                    raise IntegrityError(f"Truncated chunk header at chunk {chunk_index}.")

                pt_len, flags = _CHUNK_HEADER_STRUCT.unpack_from(header_buf, 0)
                if flags not in (CHUNK_FLAG_INTERMEDIATE, CHUNK_FLAG_FINAL):
                    raise IntegrityError(
                        f"Invalid chunk flags 0x{flags:02x} at chunk {chunk_index}."
                    )
                if pt_len > limit:
                    raise IntegrityError(
                        f"Chunk {chunk_index} length {pt_len} exceeds max chunk size {limit}."
                    )

                expected_ct_len = pt_len + GCM_TAG_SIZE
                if len(ct_buf) < expected_ct_len:
                    ct_view.release()
                    ct_buf = bytearray(expected_ct_len)
                    ct_view = memoryview(ct_buf)
                ct_read = read_exact_into(in_stream, ct_view[:expected_ct_len])
                if ct_read < expected_ct_len:
                    raise IntegrityError(
                        f"Encrypted stream truncated inside chunk {chunk_index} "
                        f"(expected {expected_ct_len} bytes, got {ct_read})."
                    )

                if len(pt_buf) < pt_len:
                    pt_view.release()
                    _zeroize_buffer(pt_buf)
                    pt_buf = bytearray(pt_len)
                    pt_view = memoryview(pt_buf)

                needed_frame = header_size + expected_ct_len
                if len(frame_buf) < needed_frame:
                    frame_view.release()
                    frame_buf = bytearray(needed_frame)
                    frame_view = memoryview(frame_buf)

                is_final = flags == CHUNK_FLAG_FINAL
                _NONCE_LOW_STRUCT.pack_into(old_nonce_buf, 4, old_base_low ^ chunk_index)
                _CHUNK_AAD_TAIL_STRUCT.pack_into(
                    old_aad_buf, old_aad_offset, chunk_index, flags, pt_len
                )
                try:
                    old_aesgcm.decrypt_into(
                        old_nonce_buf,
                        ct_view[:expected_ct_len],
                        old_aad_buf,
                        pt_view[:pt_len],
                    )
                except InvalidTag as exc:
                    raise IntegrityError(
                        f"Authentication tag mismatch at chunk {chunk_index}. "
                        "File data may be corrupted, tampered, or reordered."
                    ) from exc

                self._write_chunk_into(
                    out_stream,
                    new_aesgcm,
                    new_nonce_buf,
                    new_base_low,
                    new_aad_buf,
                    new_aad_offset,
                    frame_buf,
                    frame_view,
                    chunk_index,
                    pt_view[:pt_len],
                    is_final=is_final,
                )
                total_plaintext += pt_len
                chunk_index += 1

                if is_final:
                    trailing = in_stream.read(1)
                    if trailing:
                        raise IntegrityError(
                            "Unexpected trailing bytes found after final authenticated chunk."
                        )
                    break

            return CipherStats(chunk_count=chunk_index, total_plaintext_bytes=total_plaintext)
        finally:
            header_view.release()
            ct_view.release()
            pt_view.release()
            frame_view.release()
            _zeroize_buffer(pt_buf)

    @staticmethod
    def _write_chunk_into(
        out_stream: BinaryIO,
        aesgcm: AESGCM,
        nonce_buf: bytearray,
        base_low: int,
        aad_buf: bytearray,
        aad_tail_offset: int,
        frame_buf: bytearray,
        frame_view: memoryview,
        chunk_index: int,
        plaintext: memoryview,
        *,
        is_final: bool,
    ) -> None:
        flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
        pt_len = len(plaintext)
        header_size = _CHUNK_HEADER_STRUCT.size
        ct_len = pt_len + GCM_TAG_SIZE
        _NONCE_LOW_STRUCT.pack_into(nonce_buf, 4, base_low ^ chunk_index)
        _CHUNK_AAD_TAIL_STRUCT.pack_into(aad_buf, aad_tail_offset, chunk_index, flags, pt_len)
        _CHUNK_HEADER_STRUCT.pack_into(frame_buf, 0, pt_len, flags)
        aesgcm.encrypt_into(
            nonce_buf,
            plaintext,
            aad_buf,
            frame_view[header_size : header_size + ct_len],
        )
        out_stream.write(frame_view[: header_size + ct_len])
