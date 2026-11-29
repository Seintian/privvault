"""Unit tests for failover recovery key generation, formatting, and checksum validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from privvault.errors import RecoveryKeyError
from privvault.recovery import (
    format_recovery_key,
    format_recovery_sheet,
    generate_recovery_key,
    parse_recovery_key,
)


def test_recovery_key_round_trip() -> None:
    raw_secret, formatted = generate_recovery_key()
    with raw_secret:
        groups = formatted.split("-")
        assert len(groups) == 14
        assert all(len(g) == 4 for g in groups)

        with parse_recovery_key(formatted) as parsed:
            assert parsed.constant_time_equals(raw_secret)

        # Case-insensitive and whitespace/hyphen-tolerant
        messy = formatted.lower().replace("-", "  ") + "\n"
        with parse_recovery_key(messy) as parsed_messy:
            assert parsed_messy.constant_time_equals(raw_secret)


def test_recovery_key_checksum_detects_typo() -> None:
    raw_secret, formatted = generate_recovery_key()
    raw_secret.zeroize()

    # Flip one Base32 character in the first group
    first = formatted[0]
    replacement = "B" if first != "B" else "C"
    corrupted = replacement + formatted[1:]
    with pytest.raises(RecoveryKeyError, match="checksum"):
        parse_recovery_key(corrupted)


def test_recovery_key_rejects_invalid_inputs() -> None:
    with pytest.raises(RecoveryKeyError, match="32 bytes"):
        format_recovery_key(b"too-short")

    with pytest.raises(RecoveryKeyError, match="length"):
        parse_recovery_key("AAAA-BBBB-CCCC")

    with pytest.raises(RecoveryKeyError, match="invalid Base32"):
        parse_recovery_key("0" * 56)


def test_format_recovery_sheet_contains_essentials() -> None:
    raw_secret, formatted = generate_recovery_key()
    raw_secret.zeroize()
    sheet = format_recovery_sheet(Path("my_secrets"), "abcdef1234567890", formatted)
    assert formatted in sheet
    assert "my_secrets" in sheet
    assert "abcdef1234567890" in sheet
    assert "privvault recover" in sheet
