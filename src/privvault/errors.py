"""Structured domain exception hierarchy for privvault."""

from __future__ import annotations


class PrivVaultError(Exception):
    """Base exception for all privvault domain errors."""


class FormatError(PrivVaultError):
    """Raised when a vault manifest or encrypted file has an invalid or unsupported format."""


class AuthenticationError(PrivVaultError):
    """Raised when authentication fails (wrong password, recovery key, or HMAC mismatch)."""


class IntegrityError(PrivVaultError):
    """Raised when encrypted file metadata or payload chunks are tampered or truncated."""


class InvalidStateTransitionError(PrivVaultError):
    """Raised when an illegal vault lifecycle state transition is attempted."""


class PathSafetyError(PrivVaultError):
    """Raised when a path or restored filename attempts traversal or symlink escape."""


class RecoveryKeyError(PrivVaultError):
    """Raised when a recovery key is malformed or fails its SHA-256 checksum."""
