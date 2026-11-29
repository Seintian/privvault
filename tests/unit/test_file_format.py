"""Unit tests for `.pvf` binary file format, header parsing, tamper detection, and atomic I/O."""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from privvault.errors import FormatError, IntegrityError, PathSafetyError
from privvault.file_format import (
    _FILE_HEADER_STRUCT,
    MAX_ENC_META_SIZE,
    PVF_MAGIC,
    PVF_VERSION,
    _decrypt_and_validate_metadata,
    _meta_aad,
    decrypt_file_in_place,
    derive_file_subkey,
    encrypt_file_in_place,
    read_file_header,
    verify_encrypted_file,
)
from privvault.manifest import generate_dek
from privvault.path_safety import TEMP_FILE_PREFIX
from privvault.strategies.cipher import MAX_CHUNK_SIZE, Aes256GcmChunkCipher
from privvault.strategies.naming import ObfuscatedNamingStrategy, SuffixNamingStrategy


def test_derive_file_subkey_rejects_invalid_salt_length() -> None:
    with generate_dek() as dek, pytest.raises(FormatError, match="salt length"):
        derive_file_subkey(dek, b"short")


def test_read_file_header_rejects_malformed_headers() -> None:
    # Too short
    with pytest.raises(FormatError, match="too short"):
        read_file_header(io.BytesIO(b"PVF2short"))

    salt = b"\x01" * 16
    meta_nonce = b"\x02" * 12
    base_nonce = b"\x03" * 12

    # Bad magic
    bad_magic = _FILE_HEADER_STRUCT.pack(b"XXXX", PVF_VERSION, salt, meta_nonce, base_nonce, 64, 32)
    with pytest.raises(FormatError, match="magic"):
        read_file_header(io.BytesIO(bad_magic + b"\x00" * 32))

    # Bad version
    bad_ver = _FILE_HEADER_STRUCT.pack(PVF_MAGIC, 99, salt, meta_nonce, base_nonce, 64, 32)
    with pytest.raises(FormatError, match="version"):
        read_file_header(io.BytesIO(bad_ver + b"\x00" * 32))

    # Invalid chunk_size (0 and > MAX_CHUNK_SIZE)
    for bad_cs in (0, MAX_CHUNK_SIZE + 1):
        hdr = _FILE_HEADER_STRUCT.pack(
            PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, bad_cs, 32
        )
        with pytest.raises(FormatError, match="chunk_size"):
            read_file_header(io.BytesIO(hdr + b"\x00" * 32))

    # Invalid enc_meta_len (0 and > MAX_ENC_META_SIZE)
    for bad_ml in (0, MAX_ENC_META_SIZE + 1):
        hdr = _FILE_HEADER_STRUCT.pack(
            PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, 64, bad_ml
        )
        with pytest.raises(FormatError, match="metadata length"):
            read_file_header(io.BytesIO(hdr + b"\x00" * 32))

    # Truncated encrypted metadata
    trunc_hdr = _FILE_HEADER_STRUCT.pack(
        PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, 64, 40
    )
    with pytest.raises(IntegrityError, match="Truncated"):
        read_file_header(io.BytesIO(trunc_hdr + b"\x00" * 10))


def test_pvf_bitflip_in_magic_header_metadata_and_wrong_key(tmp_path: Path) -> None:
    src = tmp_path / "doc.txt"
    src.write_bytes(b"hello world" * 100)
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = SuffixNamingStrategy()

    with generate_dek() as dek, generate_dek() as wrong_dek:
        res = encrypt_file_in_place(src, tmp_path, dek, cipher, naming)
        enc_path = res.target_path
        original = enc_path.read_bytes()

        # 1. Bit-flip in magic (byte 0) -> FormatError
        flipped_magic = bytearray(original)
        flipped_magic[0] ^= 0x01
        enc_path.write_bytes(bytes(flipped_magic))
        with pytest.raises(FormatError, match="magic"):
            verify_encrypted_file(enc_path, tmp_path, dek, cipher)

        # 2. Bit-flip in fixed header salt (byte 10) -> IntegrityError (subkey + AAD mismatch)
        flipped_salt = bytearray(original)
        flipped_salt[10] ^= 0x80
        enc_path.write_bytes(bytes(flipped_salt))
        with pytest.raises(IntegrityError, match="metadata authentication failed"):
            verify_encrypted_file(enc_path, tmp_path, dek, cipher)

        # 3. Bit-flip in encrypted metadata block -> IntegrityError
        flipped_meta = bytearray(original)
        flipped_meta[_FILE_HEADER_STRUCT.size + 2] ^= 0x40
        enc_path.write_bytes(bytes(flipped_meta))
        with pytest.raises(IntegrityError, match="metadata authentication failed"):
            verify_encrypted_file(enc_path, tmp_path, dek, cipher)

        # 4. Wrong DEK -> IntegrityError
        enc_path.write_bytes(original)
        with pytest.raises(IntegrityError, match="metadata authentication failed"):
            verify_encrypted_file(enc_path, tmp_path, wrong_dek, cipher)


def test_malformed_and_traversal_decrypted_metadata_rejected(tmp_path: Path) -> None:
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    with generate_dek() as dek:
        salt = os.urandom(16)
        meta_nonce = os.urandom(12)
        base_nonce = os.urandom(12)

        def _write_crafted_pvf(filename: str, raw_meta_bytes: bytes) -> Path:
            enc_meta_len = len(raw_meta_bytes) + 16
            fixed = _FILE_HEADER_STRUCT.pack(
                PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, 64, enc_meta_len
            )
            with derive_file_subkey(dek, salt) as subkey:
                enc_meta = AESGCM(subkey.expose()).encrypt(
                    meta_nonce, raw_meta_bytes, _meta_aad(fixed)
                )
            out = tmp_path / filename
            out.write_bytes(fixed + enc_meta)
            return out

        # Malformed JSON inside authenticated metadata
        bad_json_pvf = _write_crafted_pvf("bad_json.pvf", b"not-json")
        with pytest.raises(FormatError, match="Malformed decrypted file metadata"):
            verify_encrypted_file(bad_json_pvf, tmp_path, dek, cipher)

        # Path traversal inside authenticated metadata
        evil_meta = json.dumps({"name": "evil.txt", "rel_path": "../../outside.txt"}).encode(
            "utf-8"
        )
        evil_pvf = _write_crafted_pvf("evil.pvf", evil_meta)
        with pytest.raises(PathSafetyError):
            verify_encrypted_file(evil_pvf, tmp_path, dek, cipher)


def test_readonly_file_encrypt_and_decrypt_in_place(tmp_path: Path) -> None:
    """Read-only files (common on Windows) must encrypt and decrypt cleanly."""
    src = tmp_path / "readonly.txt"
    payload = b"read-only secret content"
    src.write_bytes(payload)
    os.chmod(src, stat.S_IREAD)

    cipher = Aes256GcmChunkCipher()
    naming = ObfuscatedNamingStrategy()
    with generate_dek() as dek:
        enc_res = encrypt_file_in_place(src, tmp_path, dek, cipher, naming)
        assert not src.exists()
        assert enc_res.target_path.is_file()

        # Also mark the encrypted `.pvf` read-only before decrypting
        os.chmod(enc_res.target_path, stat.S_IREAD)
        dec_res = decrypt_file_in_place(enc_res.target_path, tmp_path, dek, cipher, naming)
        assert not enc_res.target_path.exists()
        assert dec_res.target_path == src
        assert src.read_bytes() == payload


def test_encrypt_failure_cleans_up_temp_file_and_preserves_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "precious.txt"
    src.write_bytes(b"do not lose me")
    cipher = Aes256GcmChunkCipher()
    naming = SuffixNamingStrategy()

    def _boom(*args: object, **kwargs: object) -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr(cipher, "encrypt_stream", _boom)

    with generate_dek() as dek, pytest.raises(OSError, match="simulated disk full"):
        encrypt_file_in_place(src, tmp_path, dek, cipher, naming)

    assert src.read_bytes() == b"do not lose me"
    assert not any(p.name.startswith(TEMP_FILE_PREFIX) for p in tmp_path.iterdir())


def test_cross_platform_pvf_metadata_posix_normalization_and_unicode(tmp_path: Path) -> None:
    """Encrypted `.pvf` metadata stores canonical POSIX paths and handles Unicode & Windows seps."""
    nested = tmp_path / "projects" / "2026_résumé" / "日本語 folder"
    nested.mkdir(parents=True)
    unicode_name = "café_レポート (final).txt"
    src = nested / unicode_name
    payload = "Cross-platform Windows <-> Linux content 🌍".encode()
    src.write_bytes(payload)

    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = ObfuscatedNamingStrategy()
    with generate_dek() as dek:
        enc_res = encrypt_file_in_place(src, tmp_path, dek, cipher, naming)
        enc_path = enc_res.target_path
        assert not src.exists()

        # Verify raw decrypted header metadata uses POSIX `/` separators (never `\`).
        with enc_path.open("rb") as f_in:
            header = read_file_header(f_in)
            with derive_file_subkey(dek, header.file_salt) as subkey:
                meta = _decrypt_and_validate_metadata(header, subkey, tmp_path)
                assert meta.name == unicode_name
                assert meta.rel_path == f"projects/2026_résumé/日本語 folder/{unicode_name}"
                assert "\\" not in meta.rel_path

        # Verify and decrypt back identically.
        ver_res = verify_encrypted_file(enc_path, tmp_path, dek, cipher)
        assert ver_res.plaintext_bytes == len(payload)

        dec_res = decrypt_file_in_place(enc_path, tmp_path, dek, cipher, naming)
        assert dec_res.target_path == src
        assert src.read_bytes() == payload


def test_windows_backslash_rel_path_in_pvf_metadata_normalizes_cleanly(tmp_path: Path) -> None:
    """A `.pvf` header carrying Windows backslash `rel_path` normalizes to POSIX on decrypt."""
    nested = tmp_path / "sub" / "dir"
    nested.mkdir(parents=True)
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    naming = ObfuscatedNamingStrategy()
    payload = b"windows-to-linux payload"

    with generate_dek() as dek:
        salt = os.urandom(16)
        meta_nonce = os.urandom(12)
        base_nonce = os.urandom(12)
        raw_meta = json.dumps(
            {"name": "report.txt", "rel_path": "sub\\dir\\report.txt"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        fixed = _FILE_HEADER_STRUCT.pack(
            PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, 64, len(raw_meta) + 16
        )
        with derive_file_subkey(dek, salt) as subkey:
            enc_meta = AESGCM(subkey.expose()).encrypt(meta_nonce, raw_meta, _meta_aad(fixed))
            import hashlib

            header_hash = hashlib.sha256(fixed + enc_meta).digest()
            enc_path = nested / "abcdef0123456789abcdef0123456789.pvf"
            with enc_path.open("wb") as f_out:
                f_out.write(fixed)
                f_out.write(enc_meta)
                cipher.encrypt_stream(
                    io.BytesIO(payload), f_out, subkey.expose(), header_hash, base_nonce
                )

            with enc_path.open("rb") as f_in:
                header = read_file_header(f_in)
                meta = _decrypt_and_validate_metadata(header, subkey, tmp_path)
                assert meta.name == "report.txt"
                assert meta.rel_path == "sub/dir/report.txt"

        dec_res = decrypt_file_in_place(enc_path, tmp_path, dek, cipher, naming)
        assert dec_res.target_path == nested / "report.txt"
        assert (nested / "report.txt").read_bytes() == payload


def test_non_string_metadata_fields_rejected(tmp_path: Path) -> None:
    """Non-string `name` or `rel_path` in decrypted metadata JSON must raise FormatError."""
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    with generate_dek() as dek:
        salt = os.urandom(16)
        meta_nonce = os.urandom(12)
        base_nonce = os.urandom(12)

        for bad_obj in (
            ["not", "a", "dict"],
            {"name": 123, "rel_path": "a.txt"},
            {"name": "a.txt", "rel_path": ["a", "txt"]},
        ):
            raw_meta = json.dumps(bad_obj).encode("utf-8")
            fixed = _FILE_HEADER_STRUCT.pack(
                PVF_MAGIC, PVF_VERSION, salt, meta_nonce, base_nonce, 64, len(raw_meta) + 16
            )
            with derive_file_subkey(dek, salt) as subkey:
                enc_meta = AESGCM(subkey.expose()).encrypt(meta_nonce, raw_meta, _meta_aad(fixed))
            pvf = tmp_path / "bad_types.pvf"
            pvf.write_bytes(fixed + enc_meta)
            with pytest.raises(FormatError, match="Malformed decrypted file metadata"):
                verify_encrypted_file(pvf, tmp_path, dek, cipher)
