"""Unit tests for SecretBytes zeroization and redaction."""

from __future__ import annotations

import pytest

from privvault.secret import SecretBytes


def test_secret_bytes_context_manager_zeroizes() -> None:
    raw = b"super-secret-32-byte-key-material"
    with SecretBytes(raw) as secret:
        assert bool(secret.is_zeroized) is False
        assert len(secret) == len(raw)
        assert bool(secret) is True
        assert secret.expose() == raw
        assert bytes(secret.view()) == raw
        assert secret.constant_time_equals(raw)
        assert not secret.constant_time_equals(b"wrong")
        assert "super-secret" not in repr(secret)
        assert "super-secret" not in str(secret)
        assert "redacted" in repr(secret)

    assert secret.is_zeroized
    assert len(secret) == 0
    assert bool(secret) is False
    assert "zeroized" in repr(secret)

    with pytest.raises(RuntimeError, match="zeroization"):
        secret.expose()
    with pytest.raises(RuntimeError, match="zeroization"):
        secret.view()
    with pytest.raises(RuntimeError, match="zeroization"):
        secret.constant_time_equals(raw)
    with pytest.raises(RuntimeError, match="zeroized"), secret:
        pass


def test_secret_bytes_clone_is_independent() -> None:
    original = SecretBytes(b"abcdef")
    cloned = original.clone()
    original.zeroize()
    assert original.is_zeroized
    assert not cloned.is_zeroized
    assert cloned.expose() == b"abcdef"
    cloned.zeroize()
    assert cloned.is_zeroized
