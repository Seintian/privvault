"""Unit tests for KDF, Cipher, Naming, and Execution strategies."""

from __future__ import annotations

import io
import os

import pytest

from privvault.errors import FormatError, IntegrityError
from privvault.strategies import (
    Aes256GcmChunkCipher,
    Argon2idStrategy,
    Argon2Params,
    CipherStrategy,
    ExecutionStrategy,
    HkdfRecoveryStrategy,
    KdfStrategy,
    NamingStrategy,
    ObfuscatedNamingStrategy,
    ParallelThreadExecutor,
    SequentialExecutor,
    SuffixNamingStrategy,
    naming_strategy_from_mode,
)


def test_argon2id_kdf_strategy_roundtrip(fast_kdf: Argon2idStrategy) -> None:
    assert isinstance(fast_kdf, KdfStrategy)
    salt = os.urandom(16)
    with (
        fast_kdf.derive_kek(b"my-pass", salt) as k1,
        fast_kdf.derive_kek(b"my-pass", salt) as k2,
        fast_kdf.derive_kek(b"other", salt) as k3,
    ):
        assert len(k1) == 32
        assert k1.constant_time_equals(k2)
        assert not k1.constant_time_equals(k3)

    meta = fast_kdf.metadata(salt)
    rebuilt = Argon2idStrategy.from_metadata(meta)
    assert rebuilt.params == fast_kdf.params

    with pytest.raises(FormatError):
        Argon2idStrategy.from_metadata({"kdf": "pbkdf2"})
    with pytest.raises(ValueError, match="memory_cost"):
        Argon2Params(memory_cost=1)


def test_hkdf_recovery_kdf_strategy() -> None:
    strat = HkdfRecoveryStrategy()
    assert isinstance(strat, KdfStrategy)
    secret = os.urandom(32)
    salt = os.urandom(16)
    with strat.derive_kek(secret, salt) as k1, strat.derive_kek(secret, salt) as k2:
        assert len(k1) == 32
        assert k1.constant_time_equals(k2)

    assert HkdfRecoveryStrategy.from_metadata(strat.metadata(salt)).name == "hkdf-sha256"
    with pytest.raises(FormatError):
        HkdfRecoveryStrategy.from_metadata({"kdf": "unknown"})
    with pytest.raises(ValueError, match="32 bytes"):
        strat.derive_kek(b"short", salt)


@pytest.mark.parametrize("size", [0, 1, 1024, 2048, 2049, 5000])
def test_aes256gcm_chunk_cipher_roundtrip(size: int) -> None:
    cipher = Aes256GcmChunkCipher(chunk_size=1024)
    assert isinstance(cipher, CipherStrategy)

    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    plaintext = os.urandom(size)

    enc_buf = io.BytesIO()
    enc_stats = cipher.encrypt_stream(io.BytesIO(plaintext), enc_buf, key, header_hash, base_nonce)
    assert enc_stats.total_plaintext_bytes == size

    # Verify mode (out_stream=None)
    enc_buf.seek(0)
    ver_stats = cipher.decrypt_stream(enc_buf, None, key, header_hash, base_nonce)
    assert ver_stats == enc_stats

    # Decrypt mode
    enc_buf.seek(0)
    dec_buf = io.BytesIO()
    dec_stats = cipher.decrypt_stream(enc_buf, dec_buf, key, header_hash, base_nonce)
    assert dec_stats == enc_stats
    assert dec_buf.getvalue() == plaintext


def test_aes256gcm_chunk_cipher_detects_tamper_truncation_reorder_and_trailing() -> None:
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)
    plaintext = b"A" * 64 + b"B" * 64 + b"C" * 10  # 3 chunks

    enc_buf = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(plaintext), enc_buf, key, header_hash, base_nonce)
    ciphertext = enc_buf.getvalue()

    # 1. Bit-flip tamper
    tampered = bytearray(ciphertext)
    tampered[20] ^= 0x01
    with pytest.raises(IntegrityError, match="Authentication tag mismatch"):
        cipher.decrypt_stream(io.BytesIO(tampered), None, key, header_hash, base_nonce)

    # 2. Truncation mid-stream
    with pytest.raises(IntegrityError, match="truncated"):
        cipher.decrypt_stream(io.BytesIO(ciphertext[:-10]), None, key, header_hash, base_nonce)

    # 3. Truncation at exact chunk boundary (missing final chunk)
    chunk0_len = 5 + 64 + 16
    with pytest.raises(IntegrityError, match="truncated before final chunk"):
        cipher.decrypt_stream(
            io.BytesIO(ciphertext[:chunk0_len]), None, key, header_hash, base_nonce
        )

    # 4. Chunk reorder (swap chunk 0 and chunk 1)
    chunk0 = ciphertext[:chunk0_len]
    chunk1 = ciphertext[chunk0_len : chunk0_len * 2]
    rest = ciphertext[chunk0_len * 2 :]
    reordered = chunk1 + chunk0 + rest
    with pytest.raises(IntegrityError, match="Authentication tag mismatch"):
        cipher.decrypt_stream(io.BytesIO(reordered), None, key, header_hash, base_nonce)

    # 5. Trailing garbage after final chunk
    with pytest.raises(IntegrityError, match="trailing"):
        cipher.decrypt_stream(io.BytesIO(ciphertext + b"\x00"), None, key, header_hash, base_nonce)


def test_naming_strategies() -> None:
    obf = ObfuscatedNamingStrategy()
    suf = SuffixNamingStrategy()
    assert isinstance(obf, NamingStrategy)
    assert isinstance(suf, NamingStrategy)

    obf_name = obf.encrypted_name("secret.pdf")
    assert obf_name.endswith(".pvf")
    assert len(obf_name) == 32 + 4
    assert "secret" not in obf_name
    assert obf.is_encrypted_name(obf_name)
    assert obf.resolve_decrypted_name(obf_name, "secret.pdf") == "secret.pdf"

    suf_name = suf.encrypted_name("secret.pdf")
    assert suf_name == "secret.pdf.pvf"
    assert suf.is_encrypted_name(suf_name)
    assert suf.resolve_decrypted_name(suf_name, "secret.pdf") == "secret.pdf"

    assert naming_strategy_from_mode("obfuscated").mode == "obfuscated"
    assert naming_strategy_from_mode("suffix").mode == "suffix"
    with pytest.raises(FormatError):
        naming_strategy_from_mode("invalid")


def test_execution_strategies_preserve_order_and_propagate_errors() -> None:
    seq = SequentialExecutor()
    par = ParallelThreadExecutor(max_workers=4)
    assert isinstance(seq, ExecutionStrategy)
    assert isinstance(par, ExecutionStrategy)

    items = list(range(20))
    assert seq.map(lambda x: x * x, items) == [x * x for x in items]
    assert par.map(lambda x: x * x, items) == [x * x for x in items]

    def boom(x: int) -> int:
        if x == 7:
            raise ValueError("boom-7")
        return x

    with pytest.raises(ValueError, match="boom-7"):
        par.map(boom, items)
    with pytest.raises(ValueError, match="max_workers"):
        ParallelThreadExecutor(max_workers=0)
    assert par.max_workers == 4


def test_kdf_and_cipher_edge_case_validations(fast_kdf: Argon2idStrategy) -> None:
    from privvault.strategies.cipher import derive_chunk_nonce

    # Argon2id validations
    with pytest.raises(ValueError, match="time_cost"):
        Argon2Params(time_cost=0)
    with pytest.raises(ValueError, match="parallelism"):
        Argon2Params(parallelism=0)
    with pytest.raises(ValueError, match="empty"):
        fast_kdf.derive_kek(b"", os.urandom(16))
    with pytest.raises(ValueError, match="at least 8"):
        fast_kdf.derive_kek(b"pw", b"1234")
    with pytest.raises(FormatError, match="Malformed Argon2id"):
        Argon2idStrategy.from_metadata({"kdf": "argon2id", "memory_cost": "bad"})

    # HKDF validations
    rec_kdf = HkdfRecoveryStrategy()
    with pytest.raises(ValueError, match="at least 8"):
        rec_kdf.derive_kek(os.urandom(32), b"short")

    # Cipher validations
    with pytest.raises(ValueError, match="chunk_size"):
        Aes256GcmChunkCipher(chunk_size=0)
    cipher = Aes256GcmChunkCipher(chunk_size=64)
    assert cipher.name == "aes-256-gcm-chunk"

    with pytest.raises(IntegrityError, match="base nonce length"):
        derive_chunk_nonce(b"short", 0)
    with pytest.raises(IntegrityError, match="out of 64-bit range"):
        derive_chunk_nonce(b"\x00" * 12, -1)

    key = os.urandom(32)
    header_hash = os.urandom(32)
    base_nonce = os.urandom(12)

    # Truncated chunk header (< 5 bytes)
    with pytest.raises(IntegrityError, match="Truncated chunk header"):
        cipher.decrypt_stream(io.BytesIO(b"\x00\x01"), None, key, header_hash, base_nonce)

    # Invalid chunk flags byte (0x02)
    with pytest.raises(IntegrityError, match="Invalid chunk flags"):
        cipher.decrypt_stream(
            io.BytesIO(b"\x00\x00\x00\x01\x02"), None, key, header_hash, base_nonce
        )

    # Chunk length exceeding max_chunk_size
    with pytest.raises(IntegrityError, match="exceeds max chunk size"):
        cipher.decrypt_stream(
            io.BytesIO(b"\x00\x00\x01\x00\x01"),
            None,
            key,
            header_hash,
            base_nonce,
            max_chunk_size=64,
        )
