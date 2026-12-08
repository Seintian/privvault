"""Failover recovery key generation, formatting, checksum verification, and sheet printing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import UTC, datetime
from pathlib import Path

from privvault.errors import RecoveryKeyError
from privvault.secret import SecretBytes

RECOVERY_KEY_BYTES = 32  # 256-bit


def _recovery_checksum(raw: bytes) -> str:
    """Compute a 4-character Base32 (20-bit) SHA-256 checksum over the 32-byte key."""
    digest = hashlib.sha256(raw).digest()
    return base64.b32encode(digest[:3]).decode("ascii")[:4]


def generate_recovery_key() -> tuple[SecretBytes, str]:
    """Generate a 256-bit failover recovery key and its human-readable representation.

    Format: 14 groups of 4 uppercase Base32 characters separated by hyphens:
    - First 13 groups (52 Base32 chars): 256-bit random key
    - Final 14th group (4 Base32 chars): 20-bit SHA-256 checksum
    """
    raw = os.urandom(RECOVERY_KEY_BYTES)
    formatted = format_recovery_key(raw)
    return SecretBytes(raw), formatted


def format_recovery_key(raw: bytes | bytearray) -> str:
    """Format a 32-byte recovery key into dash-separated Base32 groups with checksum."""
    raw_bytes = bytes(raw)
    if len(raw_bytes) != RECOVERY_KEY_BYTES:
        raise RecoveryKeyError(f"Raw recovery key must be exactly {RECOVERY_KEY_BYTES} bytes.")
    key_b32 = base64.b32encode(raw_bytes).decode("ascii").rstrip("=")
    checksum = _recovery_checksum(raw_bytes)
    combined = key_b32 + checksum  # 52 + 4 = 56 chars = 14 * 4
    return "-".join(combined[i : i + 4] for i in range(0, len(combined), 4))


def parse_recovery_key(formatted: str) -> SecretBytes:
    """Parse and validate a human-readable recovery key, verifying its SHA-256 checksum."""
    cleaned = "".join(ch for ch in formatted.upper() if ch not in " -\t\r\n")
    if len(cleaned) != 56:
        raise RecoveryKeyError(
            "Invalid recovery key length. Expected 56 Base32 characters "
            "(14 groups of 4 separated by hyphens)."
        )
    key_b32 = cleaned[:52]
    provided_checksum = cleaned[52:]
    try:
        raw = base64.b32decode(key_b32 + "====", casefold=False)
    except Exception as exc:
        raise RecoveryKeyError("Recovery key contains invalid Base32 characters.") from exc

    if len(raw) != RECOVERY_KEY_BYTES:
        raise RecoveryKeyError("Decoded recovery key has invalid byte length.")

    # Reject non-canonical trailing padding bits in the 52nd Base32 character.
    canonical_b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    if not hmac.compare_digest(key_b32, canonical_b32):
        raise RecoveryKeyError("Recovery key has invalid trailing bits.")

    expected_checksum = _recovery_checksum(raw)
    if not provided_checksum.isascii() or not hmac.compare_digest(
        provided_checksum, expected_checksum
    ):
        raise RecoveryKeyError("Recovery key checksum mismatch. Please double-check for typos.")
    return SecretBytes(raw)


def format_recovery_sheet(vault_dir: Path, vault_id: str, recovery_key: str) -> str:
    """Format a human-readable, printable failover recovery sheet."""
    created_utc = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return (
        "========================================================================\n"
        "                    PRIVVAULT FAILOVER RECOVERY SHEET                   \n"
        "========================================================================\n"
        f"Vault Dir  : {vault_dir.name}\n"
        f"Vault ID   : {vault_id}\n"
        f"Created    : {created_utc}\n"
        "------------------------------------------------------------------------\n"
        "RECOVERY KEY (keep offline in a secure location, e.g. password manager\n"
        "or printed in a locked safe - NEVER store inside or next to the vault):\n"
        "\n"
        f"    {recovery_key}\n"
        "\n"
        "------------------------------------------------------------------------\n"
        "RECOVERY COMMANDS:\n"
        f"  Interactive recovery : privvault recover {vault_dir.name}\n"
        f"  Decrypt directly     : privvault decrypt {vault_dir.name} --use-recovery\n"
        f"  Reset password       : privvault passwd {vault_dir.name} --use-recovery\n"
        "========================================================================\n"
    )
