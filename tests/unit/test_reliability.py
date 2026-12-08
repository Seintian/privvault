"""Exhaustive reliability, fuzzing, and security-regression tests."""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path
from typing import Any

import pytest
from argon2.exceptions import HashingError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from privvault.cli import main
from privvault.errors import (
    FormatError,
    IntegrityError,
    PathSafetyError,
    PrivVaultError,
    RecoveryKeyError,
)
from privvault.file_format import (
    decrypt_file_in_place,
    encrypt_file_in_place,
    verify_encrypted_file,
)
from privvault.manifest import MAX_MANIFEST_BYTES, manifest_path, read_manifest
from privvault.path_safety import (
    place_file_no_overwrite,
    validate_safe_filename,
    walk_vault_regular_files,
)
from privvault.recovery import generate_recovery_key, parse_recovery_key
from privvault.secret import SecretBytes
from privvault.state import get_vault_status
from privvault.strategies.cipher import (
    CHUNK_FLAG_FINAL,
    CHUNK_FLAG_INTERMEDIATE,
    MAX_CHUNK_SIZE,
    Aes256GcmChunkCipher,
    _zeroize_buffer,
    build_chunk_aad,
    derive_chunk_nonce,
    read_exact_into,
)
from privvault.strategies.kdf import Argon2idStrategy
from privvault.strategies.naming import ObfuscatedNamingStrategy, SuffixNamingStrategy

# ---------------------------------------------------------------------------
# 1. Streaming Cipher Reliability & Fuzzing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "size",
    [0, 1, 63, 64, 65, 127, 128, 129, 199],
)
def test_cipher_wire_format_matches_reference_aesgcm(size: int) -> None:
    """Pre-allocated encrypt_into/decrypt_into must be bit-for-bit identical to reference format."""
    chunk_size = 64
    cipher = Aes256GcmChunkCipher(chunk_size=chunk_size)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    plaintext = os.urandom(size)

    out_enc = io.BytesIO()
    stats = cipher.encrypt_stream(io.BytesIO(plaintext), out_enc, key, header_hash, base_nonce)
    actual_ct = out_enc.getvalue()

    # Build reference wire format using standard AESGCM.encrypt() + public helpers.
    aesgcm = AESGCM(key)
    ref_parts: list[bytes] = []
    if size == 0:
        nonce = derive_chunk_nonce(base_nonce, 0)
        aad = build_chunk_aad(header_hash, 0, True, 0)
        ref_parts.append(struct.pack(">IB", 0, CHUNK_FLAG_FINAL))
        ref_parts.append(aesgcm.encrypt(nonce, b"", aad))
    else:
        chunks = [plaintext[i : i + chunk_size] for i in range(0, size, chunk_size)]
        for idx, chunk in enumerate(chunks):
            is_final = idx == len(chunks) - 1
            flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
            nonce = derive_chunk_nonce(base_nonce, idx)
            aad = build_chunk_aad(header_hash, idx, is_final, len(chunk))
            ref_parts.append(struct.pack(">IB", len(chunk), flags))
            ref_parts.append(aesgcm.encrypt(nonce, chunk, aad))

    assert actual_ct == b"".join(ref_parts)

    # Roundtrip verify & decrypt
    ver = cipher.decrypt_stream(io.BytesIO(actual_ct), None, key, header_hash, base_nonce)
    assert ver == stats
    out_dec = io.BytesIO()
    dec = cipher.decrypt_stream(io.BytesIO(actual_ct), out_dec, key, header_hash, base_nonce)
    assert dec == stats
    assert out_dec.getvalue() == plaintext


def test_cipher_short_readinto_and_nonblocking_none() -> None:
    """Exercise multi-iteration readinto() loop, zero-length target, and non-blocking None."""

    class _ShortReadIntoStream:
        def __init__(self, data: bytes, max_step: int = 3) -> None:
            self._data = data
            self._pos = 0
            self._max_step = max_step

        def readinto(self, buf: memoryview) -> int:
            if self._pos >= len(self._data):
                return 0
            take = min(self._max_step, len(buf), len(self._data) - self._pos)
            buf[:take] = self._data[self._pos : self._pos + take]
            self._pos += take
            return take

        def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._data):
                return b""
            take = len(self._data) - self._pos if n < 0 else min(n, len(self._data) - self._pos)
            out = self._data[self._pos : self._pos + take]
            self._pos += take
            return out

    class _NonBlockingStream:
        def readinto(self, buf: memoryview) -> None:
            return None

    # Zero-length target returns 0 immediately
    empty_mv = memoryview(bytearray(0))
    assert read_exact_into(_ShortReadIntoStream(b"abc"), empty_mv) == 0  # type: ignore[arg-type]

    # Non-blocking None raises BlockingIOError instead of silent EOF
    mv = memoryview(bytearray(8))
    with pytest.raises(BlockingIOError, match="Non-blocking"):
        read_exact_into(_NonBlockingStream(), mv)  # type: ignore[arg-type]

    # Full encrypt + decrypt through 3-byte short readinto() stream
    payload = os.urandom(173)
    cipher = Aes256GcmChunkCipher(chunk_size=32)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)

    enc_out = io.BytesIO()
    cipher.encrypt_stream(
        _ShortReadIntoStream(payload, max_step=3),  # type: ignore[arg-type]
        enc_out,
        key,
        header_hash,
        base_nonce,
    )
    dec_out = io.BytesIO()
    cipher.decrypt_stream(
        _ShortReadIntoStream(enc_out.getvalue(), max_step=3),  # type: ignore[arg-type]
        dec_out,
        key,
        header_hash,
        base_nonce,
    )
    assert dec_out.getvalue() == payload


def test_cipher_decrypt_variable_chunk_sizes_no_stale_buffer_leak() -> None:
    """Lazy ct_buf/pt_buf growth followed by smaller chunks must never leak stale bytes."""
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    aesgcm = AESGCM(key)

    # Chunk 0: 5 bytes -> Chunk 1: 128 bytes (grows buffer) -> Chunk 2: 3 bytes (reuses buffer)
    chunks = [b"hello", os.urandom(128), b"end"]
    stream_parts: list[bytes] = []
    for idx, pt in enumerate(chunks):
        is_final = idx == len(chunks) - 1
        flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
        nonce = derive_chunk_nonce(base_nonce, idx)
        aad = build_chunk_aad(header_hash, idx, is_final, len(pt))
        stream_parts.append(struct.pack(">IB", len(pt), flags))
        stream_parts.append(aesgcm.encrypt(nonce, pt, aad))

    cipher = Aes256GcmChunkCipher(chunk_size=64)
    out = io.BytesIO()
    stats = cipher.decrypt_stream(
        io.BytesIO(b"".join(stream_parts)),
        out,
        key,
        header_hash,
        base_nonce,
        max_chunk_size=256,
    )
    assert stats.chunk_count == 3
    assert stats.total_plaintext_bytes == sum(len(c) for c in chunks)
    assert out.getvalue() == b"".join(chunks)


def test_cipher_exhaustive_truncation_and_bitflip_fuzz() -> None:
    """Every truncation offset and every single-bit flip in a multi-chunk stream must fail."""
    cipher = Aes256GcmChunkCipher(chunk_size=32)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    plaintext = os.urandom(70)  # 3 chunks: 32 + 32 + 6

    enc_buf = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(plaintext), enc_buf, key, header_hash, base_nonce)
    ct = enc_buf.getvalue()

    # Every truncation offset 0 .. len(ct) - 1 must raise IntegrityError
    for cut in range(len(ct)):
        with pytest.raises(IntegrityError):
            cipher.decrypt_stream(io.BytesIO(ct[:cut]), None, key, header_hash, base_nonce)

    # Every single-byte bit-flip 0 .. len(ct) - 1 must raise IntegrityError
    for pos in range(len(ct)):
        mutated = bytearray(ct)
        mutated[pos] ^= 0x80
        with pytest.raises(IntegrityError):
            cipher.decrypt_stream(io.BytesIO(mutated), None, key, header_hash, base_nonce)


def test_cipher_max_chunk_size_validation_and_zeroize_helper() -> None:
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)

    with pytest.raises(ValueError, match="max_chunk_size"):
        cipher.decrypt_stream(io.BytesIO(b""), None, key, header_hash, base_nonce, max_chunk_size=0)
    with pytest.raises(ValueError, match="max_chunk_size"):
        cipher.decrypt_stream(
            io.BytesIO(b""),
            None,
            key,
            header_hash,
            base_nonce,
            max_chunk_size=MAX_CHUNK_SIZE + 1,
        )

    buf = bytearray(b"top-secret-plaintext")
    _zeroize_buffer(buf)
    assert buf == bytearray(len(buf))


# ---------------------------------------------------------------------------
# 2. In-Place File Format Safety Regressions
# ---------------------------------------------------------------------------


def test_decrypt_same_path_preserves_decrypted_file(tmp_path: Path) -> None:
    """When restored target_path == enc_path, decrypt must not delete the file or fail on Win."""
    vault = tmp_path / "vault"
    vault.mkdir()
    orig = vault / "payload.pvf"
    plaintext = b"important-binary-data-\x00\xff" * 200
    orig.write_bytes(plaintext)

    dek = SecretBytes(os.urandom(32))
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = ObfuscatedNamingStrategy()

    # Encrypt payload.pvf -> <32hex>.pvf (meta.name == "payload.pvf")
    enc_res = encrypt_file_in_place(orig, vault, dek, cipher, naming)
    assert not orig.exists()
    # Rename encrypted file so enc_path == target_path ("payload.pvf")
    enc_res.target_path.rename(orig)
    assert orig.exists()

    dec_res = decrypt_file_in_place(orig, vault, dek, cipher, naming)
    assert dec_res.target_path == orig
    assert orig.exists()
    assert orig.read_bytes() == plaintext


def test_encrypt_rejects_oversized_metadata_before_mutating_disk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """encrypt_file_in_place must reject metadata > MAX_ENC_META_SIZE before deleting source."""
    vault = tmp_path / "vault"
    vault.mkdir()
    src = vault / "normal.txt"
    src.write_bytes(b"keep-me-safe")

    monkeypatch.setattr("privvault.file_format.MAX_ENC_META_SIZE", 16)
    dek = SecretBytes(os.urandom(32))

    with pytest.raises(FormatError, match="exceeds maximum allowed"):
        encrypt_file_in_place(
            src, vault, dek, Aes256GcmChunkCipher(chunk_size=64), ObfuscatedNamingStrategy()
        )
    assert src.exists()
    assert src.read_bytes() == b"keep-me-safe"
    assert list(vault.iterdir()) == [src]


def test_decrypt_and_verify_reject_symlink_escape_enc_path(tmp_path: Path) -> None:
    """Direct API calls with a symlinked enc_path escaping vault_root must raise PathSafetyError."""
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside.pvf"
    outside.write_bytes(b"not-a-vault-file")

    link = vault / "escape.pvf"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    dek = SecretBytes(os.urandom(32))
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = SuffixNamingStrategy()

    with pytest.raises(PathSafetyError, match="escapes vault root"):
        decrypt_file_in_place(link, vault, dek, cipher, naming)
    with pytest.raises(PathSafetyError, match="escapes vault root"):
        verify_encrypted_file(link, vault, dek, cipher)
    assert outside.read_bytes() == b"not-a-vault-file"


# ---------------------------------------------------------------------------
# 3. Manifest & Path Safety Regressions
# ---------------------------------------------------------------------------


def test_read_manifest_bounded_size_and_symlink_rejection(tmp_path: Path) -> None:
    """read_manifest must reject oversized manifests without unbounded reads and reject symlinks."""
    vault = tmp_path / "vault"
    vault.mkdir()
    mpath = manifest_path(vault)
    mpath.write_bytes(b"x" * (MAX_MANIFEST_BYTES + 10))
    with pytest.raises(FormatError, match="exceeds maximum allowed size"):
        read_manifest(vault)

    # Symlink manifest rejection
    mpath.unlink()
    outside_meta = tmp_path / "external.meta"
    outside_meta.write_text("{}", encoding="utf-8")
    try:
        mpath.symlink_to(outside_meta)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    with pytest.raises(PathSafetyError, match="must not be a symlink"):
        read_manifest(vault)


def test_path_safety_temp_filename_and_broken_symlink_no_overwrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Temp-prefixed names are rejected, and place_file_no_overwrite refuses broken symlinks."""
    with pytest.raises(PathSafetyError, match="reserved temp file prefix"):
        validate_safe_filename(".pv.tmp.hijack")

    src = tmp_path / "src.tmp"
    src.write_bytes(b"new-content")
    broken_dst = tmp_path / "broken_link"
    try:
        broken_dst.symlink_to(tmp_path / "nonexistent_target")
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    # Simulate FAT32/exFAT where os.link raises OSError
    def _fail_link(_s: Any, _d: Any) -> None:
        raise OSError("hard links unsupported")

    monkeypatch.setattr(os, "link", _fail_link)
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        place_file_no_overwrite(src, broken_dst)
    assert broken_dst.is_symlink()


def test_walk_handles_nested_manifest_name_and_literal_pvf_status(tmp_path: Path) -> None:
    """Only root .privvault.meta is reserved; literal '.pvf' counts as plaintext in status."""
    vault = tmp_path / "vault"
    sub = vault / "sub"
    sub.mkdir(parents=True)
    nested_meta = sub / ".privvault.meta"
    nested_meta.write_text("user file", encoding="utf-8")
    literal_pvf = vault / ".pvf"
    literal_pvf.write_text("not encrypted", encoding="utf-8")

    walked = list(walk_vault_regular_files(vault))
    assert nested_meta.resolve() in walked
    assert literal_pvf.resolve() in walked

    status = get_vault_status(vault)
    assert status.encrypted_files == 0
    assert status.plaintext_files == 2


# ---------------------------------------------------------------------------
# 4. Recovery Key, SecretBytes, KDF, & CLI Regressions
# ---------------------------------------------------------------------------


def test_parse_recovery_key_non_ascii_checksum_raises_recovery_key_error() -> None:
    """Non-ASCII characters in the checksum group must raise RecoveryKeyError, not TypeError."""
    secret, formatted = generate_recovery_key()
    secret.zeroize()
    # Replace the last 4-char checksum group with non-ASCII chars of length 4
    corrupted = formatted[:-4] + "éééé"
    with pytest.raises(RecoveryKeyError, match="checksum mismatch"):
        parse_recovery_key(corrupted)


def test_secret_bytes_clone_and_compare_after_zeroization() -> None:
    s1 = SecretBytes(b"alpha-secret")
    s2 = s1.clone()
    assert s1.constant_time_equals(s2)
    assert s1.constant_time_equals(b"alpha-secret")

    s2.zeroize()
    with pytest.raises(RuntimeError, match="zeroization"):
        s1.constant_time_equals(s2)
    with pytest.raises(RuntimeError, match="zeroization"):
        s2.clone()
    s1.zeroize()


def test_argon2id_wraps_hashing_error_as_privvault_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(**_kwargs: Any) -> bytes:
        raise HashingError("simulated OOM")

    monkeypatch.setattr("privvault.strategies.kdf.hash_secret_raw", _boom)
    strat = Argon2idStrategy()
    with pytest.raises(PrivVaultError, match="Argon2id key derivation failed"):
        strat.derive_kek(b"password", os.urandom(16))


def test_cli_eoferror_exits_cleanly_with_code_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Closed stdin during interactive prompt must exit with 1, not EXIT_INTERNAL_ERROR (4)."""
    vault = tmp_path / "eof_vault"
    vault.mkdir()
    (vault / "file.txt").write_text("data", encoding="utf-8")

    def _raise_eof(_prompt: str = "") -> str:
        raise EOFError("stdin closed")

    monkeypatch.setattr("getpass.getpass", _raise_eof)
    rc = main(["encrypt", str(vault)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Error:" in err
    assert "Unexpected internal error" not in err
