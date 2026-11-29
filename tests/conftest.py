"""Shared pytest fixtures for privvault unit, integration, and e2e tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from privvault.strategies.kdf import Argon2idStrategy, Argon2Params

FAST_ARGON2_PARAMS = Argon2Params(memory_cost=1024, time_cost=1, parallelism=1)


@pytest.fixture
def fast_kdf() -> Argon2idStrategy:
    """Fast Argon2id strategy for rapid deterministic tests."""
    return Argon2idStrategy(FAST_ARGON2_PARAMS)


@pytest.fixture
def sample_tree(tmp_path: Path) -> tuple[Path, dict[str, bytes]]:
    """Create a nested folder tree with empty dirs, UTF-8, binary, and multi-chunk files."""
    root = tmp_path / "vault_data"
    root.mkdir()
    (root / "empty_subdir").mkdir()
    (root / "nested" / "deep" / "dir").mkdir(parents=True)

    expected: dict[str, bytes] = {
        "hello.txt": "Hello, privvault! UTF-8: café 日本語 🔐\n".encode(),
        "empty.bin": b"",
        "nested/binary.dat": os.urandom(4096),
        "nested/deep/dir/large.bin": os.urandom(64 * 1024 * 3 + 12345),  # > 3 chunks
        "nested/exact_boundary.bin": os.urandom(64 * 1024 * 2),  # exact 2-chunk boundary
    }

    for rel, content in expected.items():
        fpath = root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(content)

    return root, expected
