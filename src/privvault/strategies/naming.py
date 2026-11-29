"""Filename encryption naming strategies."""

from __future__ import annotations

import os
from typing import Literal, Protocol, runtime_checkable

from privvault.errors import FormatError
from privvault.path_safety import ENCRYPTED_SUFFIX, validate_safe_filename

NamingMode = Literal["obfuscated", "suffix"]


@runtime_checkable
class NamingStrategy(Protocol):
    """Strategy interface controlling encrypted filenames on disk."""

    @property
    def mode(self) -> NamingMode:
        """Canonical naming mode stored in `.privvault.meta`."""
        ...

    def encrypted_name(self, original_name: str) -> str:
        """Return the encrypted filename for `original_name`."""
        ...

    def is_encrypted_name(self, filename: str) -> bool:
        """Return True if `filename` represents an encrypted vault file."""
        ...

    def resolve_decrypted_name(self, encrypted_filename: str, header_original_name: str) -> str:
        """Validate and return the restored plaintext filename."""
        ...


class ObfuscatedNamingStrategy:
    """Default strategy: replaces filenames with random `<32-hex>.pvf` names.

    Original filenames and extensions are hidden on disk and restored from the
    authenticated encrypted file header during decryption.
    """

    @property
    def mode(self) -> NamingMode:
        return "obfuscated"

    def encrypted_name(self, original_name: str) -> str:
        validate_safe_filename(original_name)
        return f"{os.urandom(16).hex()}{ENCRYPTED_SUFFIX}"

    def is_encrypted_name(self, filename: str) -> bool:
        return filename.endswith(ENCRYPTED_SUFFIX) and len(filename) > len(ENCRYPTED_SUFFIX)

    def resolve_decrypted_name(self, encrypted_filename: str, header_original_name: str) -> str:
        return validate_safe_filename(header_original_name)


class SuffixNamingStrategy:
    """Optional `--keep-names` strategy: appends `.pvf` to the original filename."""

    @property
    def mode(self) -> NamingMode:
        return "suffix"

    def encrypted_name(self, original_name: str) -> str:
        safe = validate_safe_filename(original_name)
        return f"{safe}{ENCRYPTED_SUFFIX}"

    def is_encrypted_name(self, filename: str) -> bool:
        return filename.endswith(ENCRYPTED_SUFFIX) and len(filename) > len(ENCRYPTED_SUFFIX)

    def resolve_decrypted_name(self, encrypted_filename: str, header_original_name: str) -> str:
        return validate_safe_filename(header_original_name)


def naming_strategy_from_mode(mode: str) -> NamingStrategy:
    """Instantiate the NamingStrategy corresponding to a manifest naming mode."""
    if mode == "obfuscated":
        return ObfuscatedNamingStrategy()
    if mode == "suffix":
        return SuffixNamingStrategy()
    raise FormatError(f"Unsupported naming mode: {mode!r}")
