"""Cryptographic primitives and binary format definitions for privvault.

Architecture:
- Envelope encryption with a random 256-bit Data Encryption Key (DEK) per vault.
- Key Slot 1 (Password): Argon2id -> 256-bit KEK -> AES-256-GCM wraps DEK.
- Key Slot 2 (Failover Recovery Key): 256-bit random key formatted as Base32 groups
  with a SHA-256 checksum group -> HKDF-SHA256 -> 256-bit KEK -> AES-256-GCM wraps DEK.
- Full-header HMAC-SHA256 keyed by DEK detects any modification to any header field
  (including the unused key slot) while allowing password changes without re-encrypting
  the payload.
- Streaming payload encryption: 64 KiB chunks encrypted with AES-256-GCM using unique
  per-chunk nonces (base_nonce XOR chunk_index) and AAD binding the immutable payload
  header hash, chunk index, final-chunk flag, and plaintext length.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from typing import Any, BinaryIO

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PVLT"
FORMAT_VERSION = 1

DEK_SIZE = 32  # 256-bit
KEK_SIZE = 32  # 256-bit
SALT_SIZE = 16  # 128-bit
NONCE_SIZE = 12  # 96-bit AES-GCM nonce
GCM_TAG_SIZE = 16  # 128-bit AES-GCM tag
HEADER_MAC_SIZE = 32  # HMAC-SHA256
VAULT_ID_SIZE = 16  # 128-bit random vault ID

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_HEADER_SIZE = 1024 * 1024  # 1 MiB safety cap
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB safety cap

# Argon2id defaults: 64 MiB memory, 3 iterations, 4 lanes
DEFAULT_ARGON2_MEMORY_COST = 65536  # KiB (64 MiB)
DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_PARALLELISM = 4

CHUNK_FLAG_INTERMEDIATE = 0x00
CHUNK_FLAG_FINAL = 0x01

_HEADER_PREFIX_STRUCT = struct.Struct(">4sHI")  # magic, version, header_len
_CHUNK_HEADER_STRUCT = struct.Struct(">IB")  # plaintext_len, flags


class PrivVaultError(Exception):
    """Base exception for all privvault errors."""


class VaultFormatError(PrivVaultError):
    """Raised when a vault file has an invalid or unsupported binary format."""


class VaultAuthenticationError(PrivVaultError):
    """Raised when authentication fails (wrong password, recovery key, or header MAC)."""


class VaultIntegrityError(PrivVaultError):
    """Raised when encrypted payload chunks are tampered, reordered, or truncated."""


class RecoveryKeyError(PrivVaultError):
    """Raised when a recovery key is malformed or fails its checksum."""


class UnsafeArchiveError(PrivVaultError):
    """Raised when an archive contains unsafe paths or member types."""


@dataclass(frozen=True)
class Argon2Params:
    """Parameters for Argon2id password key derivation."""

    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST
    time_cost: int = DEFAULT_ARGON2_TIME_COST
    parallelism: int = DEFAULT_ARGON2_PARALLELISM


@dataclass(frozen=True)
class VaultHeader:
    """Parsed representation of a vault header and its raw authenticated bytes."""

    version: int
    payload: dict[str, Any]
    slots: dict[str, dict[str, Any]]
    raw_prefix_and_json: bytes
    header_mac: bytes

    @property
    def vault_id(self) -> str:
        return str(self.payload["vault_id"])

    @property
    def chunk_size(self) -> int:
        return int(self.payload["chunk_size"])

    @property
    def base_nonce(self) -> bytes:
        return _b64d(self.payload["base_nonce"])

    @property
    def payload_header_hash(self) -> bytes:
        return compute_payload_header_hash(self.version, self.payload)


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_dek() -> bytes:
    """Generate a cryptographically random 256-bit Data Encryption Key."""
    return os.urandom(DEK_SIZE)


def generate_recovery_key() -> tuple[bytes, str]:
    """Generate a 256-bit failover recovery key and its human-readable representation.

    Format: 14 groups of 4 uppercase Base32 characters separated by hyphens:
    - First 13 groups (52 Base32 chars): 256-bit random key
    - Final 14th group (4 Base32 chars): 20-bit SHA-256 checksum
    """
    raw = os.urandom(32)
    return raw, format_recovery_key(raw)


def _recovery_checksum(raw: bytes) -> str:
    digest = hashlib.sha256(raw).digest()
    return base64.b32encode(digest[:3]).decode("ascii")[:4]


def format_recovery_key(raw: bytes) -> str:
    """Format a 32-byte recovery key into dash-separated Base32 groups with checksum."""
    if len(raw) != 32:
        raise RecoveryKeyError("Raw recovery key must be exactly 32 bytes.")
    key_b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    checksum = _recovery_checksum(raw)
    combined = key_b32 + checksum  # 52 + 4 = 56 chars = 14 * 4
    return "-".join(combined[i : i + 4] for i in range(0, len(combined), 4))


def parse_recovery_key(formatted: str) -> bytes:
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

    if len(raw) != 32:
        raise RecoveryKeyError("Decoded recovery key has invalid byte length.")

    # Reject non-canonical trailing padding bits in the 52nd Base32 character.
    canonical_b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    if not hmac.compare_digest(key_b32, canonical_b32):
        raise RecoveryKeyError("Recovery key has invalid trailing bits.")

    expected_checksum = _recovery_checksum(raw)
    if not hmac.compare_digest(provided_checksum, expected_checksum):
        raise RecoveryKeyError(
            "Recovery key checksum mismatch. Please double-check for typos."
        )
    return raw


def compute_payload_header_hash(version: int, payload: dict[str, Any]) -> bytes:
    """Compute SHA-256 over the immutable payload metadata."""
    h = hashlib.sha256()
    h.update(MAGIC)
    h.update(struct.pack(">H", version))
    h.update(_canonical_json(payload))
    return h.digest()


def derive_password_kek(
    password: str,
    salt: bytes,
    params: Argon2Params,
) -> bytes:
    """Derive a 256-bit KEK from a user password using Argon2id."""
    if not password:
        raise ValueError("Password must not be empty.")
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEK_SIZE,
        type=Type.ID,
    )


def derive_recovery_kek(recovery_raw: bytes, salt: bytes) -> bytes:
    """Derive a 256-bit KEK from the 256-bit recovery key using HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEK_SIZE,
        salt=salt,
        info=b"privvault:v1:recovery-kek",
    )
    return hkdf.derive(recovery_raw)


def _password_slot_aad(payload_header_hash: bytes, kdf_meta: dict[str, Any]) -> bytes:
    return b"privvault:v1:slot:password" + payload_header_hash + _canonical_json(kdf_meta)


def _recovery_slot_aad(payload_header_hash: bytes, kdf_meta: dict[str, Any]) -> bytes:
    return b"privvault:v1:slot:recovery" + payload_header_hash + _canonical_json(kdf_meta)


def build_password_slot(
    dek: bytes,
    password: str,
    payload_header_hash: bytes,
    argon2_params: Argon2Params | None = None,
) -> dict[str, Any]:
    """Create Key Slot 1 by wrapping the DEK with an Argon2id-derived KEK."""
    params = argon2_params or Argon2Params()
    salt = os.urandom(SALT_SIZE)
    kek = derive_password_kek(password, salt, params)
    nonce = os.urandom(NONCE_SIZE)
    kdf_meta = {
        "kdf": "argon2id",
        "salt": _b64e(salt),
        "memory_cost": params.memory_cost,
        "time_cost": params.time_cost,
        "parallelism": params.parallelism,
    }
    aad = _password_slot_aad(payload_header_hash, kdf_meta)
    wrapped = AESGCM(kek).encrypt(nonce, dek, aad)
    return {
        **kdf_meta,
        "nonce": _b64e(nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def build_recovery_slot(
    dek: bytes,
    recovery_raw: bytes,
    payload_header_hash: bytes,
) -> dict[str, Any]:
    """Create Key Slot 2 by wrapping the DEK with an HKDF-SHA256-derived KEK."""
    salt = os.urandom(SALT_SIZE)
    kek = derive_recovery_kek(recovery_raw, salt)
    nonce = os.urandom(NONCE_SIZE)
    kdf_meta = {
        "kdf": "hkdf-sha256",
        "salt": _b64e(salt),
    }
    aad = _recovery_slot_aad(payload_header_hash, kdf_meta)
    wrapped = AESGCM(kek).encrypt(nonce, dek, aad)
    return {
        **kdf_meta,
        "nonce": _b64e(nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def create_header(
    dek: bytes,
    password: str,
    recovery_raw: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    argon2_params: Argon2Params | None = None,
) -> VaultHeader:
    """Create a complete, authenticated VaultHeader with Password and Recovery slots."""
    if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between 1 and {MAX_CHUNK_SIZE}.")

    payload = {
        "vault_id": os.urandom(VAULT_ID_SIZE).hex(),
        "chunk_size": chunk_size,
        "base_nonce": _b64e(os.urandom(NONCE_SIZE)),
        "archive_format": "tar",
    }
    payload_hash = compute_payload_header_hash(FORMAT_VERSION, payload)
    slots = {
        "password": build_password_slot(dek, password, payload_hash, argon2_params),
        "recovery": build_recovery_slot(dek, recovery_raw, payload_hash),
    }
    return serialize_header(FORMAT_VERSION, payload, slots, dek)


def serialize_header(
    version: int,
    payload: dict[str, Any],
    slots: dict[str, dict[str, Any]],
    dek: bytes,
) -> VaultHeader:
    """Serialize header components to canonical bytes and compute HMAC-SHA256."""
    header_json = _canonical_json({"payload": payload, "slots": slots})
    if len(header_json) > MAX_HEADER_SIZE:
        raise VaultFormatError("Serialized header exceeds maximum allowed size.")
    prefix = _HEADER_PREFIX_STRUCT.pack(MAGIC, version, len(header_json))
    raw_prefix_and_json = prefix + header_json
    header_mac = hmac.new(dek, raw_prefix_and_json, hashlib.sha256).digest()
    return VaultHeader(
        version=version,
        payload=payload,
        slots=slots,
        raw_prefix_and_json=raw_prefix_and_json,
        header_mac=header_mac,
    )


def write_header(stream: BinaryIO, header: VaultHeader) -> None:
    """Write the binary header and its HMAC to an output stream."""
    stream.write(header.raw_prefix_and_json)
    stream.write(header.header_mac)


def read_header(stream: BinaryIO) -> VaultHeader:
    """Read and parse a VaultHeader from a binary stream (before MAC verification)."""
    prefix = _read_exact(stream, _HEADER_PREFIX_STRUCT.size)
    if len(prefix) < _HEADER_PREFIX_STRUCT.size:
        raise VaultFormatError("File is too short to be a valid privvault archive.")

    magic, version, header_len = _HEADER_PREFIX_STRUCT.unpack(prefix)
    if magic != MAGIC:
        raise VaultFormatError("Invalid vault magic bytes. Not a privvault file.")
    if version != FORMAT_VERSION:
        raise VaultFormatError(f"Unsupported vault format version: {version}.")
    if header_len == 0 or header_len > MAX_HEADER_SIZE:
        raise VaultFormatError(f"Invalid header length: {header_len}.")

    header_json = _read_exact(stream, header_len)
    if len(header_json) < header_len:
        raise VaultFormatError("Truncated vault header.")

    header_mac = _read_exact(stream, HEADER_MAC_SIZE)
    if len(header_mac) < HEADER_MAC_SIZE:
        raise VaultFormatError("Truncated vault header MAC.")

    try:
        parsed = json.loads(header_json.decode("utf-8"))
        payload = parsed["payload"]
        slots = parsed["slots"]
        chunk_size = int(payload["chunk_size"])
        base_nonce = _b64d(payload["base_nonce"])
        if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
            raise ValueError("Invalid chunk_size")
        if len(base_nonce) != NONCE_SIZE:
            raise ValueError("Invalid base_nonce length")
        if "password" not in slots or "recovery" not in slots:
            raise ValueError("Missing required key slots")
    except Exception as exc:
        raise VaultFormatError("Malformed vault header metadata.") from exc

    return VaultHeader(
        version=version,
        payload=payload,
        slots=slots,
        raw_prefix_and_json=prefix + header_json,
        header_mac=header_mac,
    )


def verify_header_mac(header: VaultHeader, dek: bytes) -> None:
    """Verify the full-header HMAC-SHA256 using the unwrapped DEK."""
    expected = hmac.new(dek, header.raw_prefix_and_json, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, header.header_mac):
        raise VaultAuthenticationError(
            "Vault header MAC verification failed. The vault header may have been tampered with."
        )


def unwrap_dek_with_password(header: VaultHeader, password: str) -> bytes:
    """Unwrap the DEK from Key Slot 1 using the user password and verify header MAC."""
    try:
        slot = header.slots["password"]
        if slot.get("kdf") != "argon2id":
            raise VaultFormatError("Unsupported password slot KDF.")
        salt = _b64d(slot["salt"])
        nonce = _b64d(slot["nonce"])
        wrapped = _b64d(slot["wrapped_dek"])
        params = Argon2Params(
            memory_cost=int(slot["memory_cost"]),
            time_cost=int(slot["time_cost"]),
            parallelism=int(slot["parallelism"]),
        )
        kdf_meta = {
            "kdf": "argon2id",
            "salt": slot["salt"],
            "memory_cost": params.memory_cost,
            "time_cost": params.time_cost,
            "parallelism": params.parallelism,
        }
    except VaultFormatError:
        raise
    except Exception as exc:
        raise VaultFormatError("Malformed password key slot.") from exc

    if not password:
        raise VaultAuthenticationError("Incorrect password.")

    kek = derive_password_kek(password, salt, params)
    aad = _password_slot_aad(header.payload_header_hash, kdf_meta)
    try:
        dek = AESGCM(kek).decrypt(nonce, wrapped, aad)
    except InvalidTag as exc:
        raise VaultAuthenticationError(
            "Authentication failed: incorrect password or tampered vault header."
        ) from exc

    if len(dek) != DEK_SIZE:
        raise VaultFormatError("Unwrapped DEK has invalid length.")

    verify_header_mac(header, dek)
    return dek


def unwrap_dek_with_recovery_key(header: VaultHeader, recovery_key: str) -> bytes:
    """Unwrap the DEK from Key Slot 2 using the failover recovery key and verify header MAC."""
    recovery_raw = parse_recovery_key(recovery_key)
    try:
        slot = header.slots["recovery"]
        if slot.get("kdf") != "hkdf-sha256":
            raise VaultFormatError("Unsupported recovery slot KDF.")
        salt = _b64d(slot["salt"])
        nonce = _b64d(slot["nonce"])
        wrapped = _b64d(slot["wrapped_dek"])
        kdf_meta = {
            "kdf": "hkdf-sha256",
            "salt": slot["salt"],
        }
    except VaultFormatError:
        raise
    except Exception as exc:
        raise VaultFormatError("Malformed recovery key slot.") from exc

    kek = derive_recovery_kek(recovery_raw, salt)
    aad = _recovery_slot_aad(header.payload_header_hash, kdf_meta)
    try:
        dek = AESGCM(kek).decrypt(nonce, wrapped, aad)
    except InvalidTag as exc:
        raise VaultAuthenticationError(
            "Authentication failed: incorrect recovery key or tampered vault header."
        ) from exc

    if len(dek) != DEK_SIZE:
        raise VaultFormatError("Unwrapped DEK has invalid length.")

    verify_header_mac(header, dek)
    return dek


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit nonce for chunk `chunk_index` by XORing with base_nonce."""
    if chunk_index < 0 or chunk_index >= (1 << 64):
        raise VaultIntegrityError("Chunk index out of 64-bit range.")
    counter_bytes = b"\x00\x00\x00\x00" + chunk_index.to_bytes(8, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, counter_bytes))


def build_chunk_aad(
    payload_header_hash: bytes,
    chunk_index: int,
    is_final: bool,
    plaintext_len: int,
) -> bytes:
    """Build AAD binding chunk index, final flag, plaintext length, and payload header."""
    flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
    return (
        b"privvault:v1:chunk"
        + payload_header_hash
        + chunk_index.to_bytes(8, "big")
        + bytes([flags])
        + plaintext_len.to_bytes(4, "big")
    )


def encrypt_chunk(
    aesgcm: AESGCM,
    payload_header_hash: bytes,
    base_nonce: bytes,
    chunk_index: int,
    plaintext: bytes,
    is_final: bool,
) -> bytes:
    """Encrypt a single plaintext chunk and frame it with length and flags."""
    flags = CHUNK_FLAG_FINAL if is_final else CHUNK_FLAG_INTERMEDIATE
    nonce = derive_chunk_nonce(base_nonce, chunk_index)
    aad = build_chunk_aad(payload_header_hash, chunk_index, is_final, len(plaintext))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    frame_header = _CHUNK_HEADER_STRUCT.pack(len(plaintext), flags)
    return frame_header + ciphertext


def read_and_decrypt_chunk(
    stream: BinaryIO,
    aesgcm: AESGCM,
    payload_header_hash: bytes,
    base_nonce: bytes,
    chunk_index: int,
    max_chunk_size: int,
) -> tuple[bytes, bool]:
    """Read, frame-validate, and decrypt the next chunk from `stream`.

    Returns `(plaintext, is_final)`.
    Raises `VaultIntegrityError` on truncation, invalid framing, or auth tag failure.
    """
    frame_header = _read_exact(stream, _CHUNK_HEADER_STRUCT.size)
    if len(frame_header) == 0:
        raise VaultIntegrityError(
            f"Vault stream truncated before final chunk (expected chunk {chunk_index})."
        )
    if len(frame_header) < _CHUNK_HEADER_STRUCT.size:
        raise VaultIntegrityError(
            f"Truncated chunk header at chunk {chunk_index}."
        )

    pt_len, flags = _CHUNK_HEADER_STRUCT.unpack(frame_header)
    if flags not in (CHUNK_FLAG_INTERMEDIATE, CHUNK_FLAG_FINAL):
        raise VaultIntegrityError(f"Invalid chunk flags 0x{flags:02x} at chunk {chunk_index}.")
    if pt_len > max_chunk_size:
        raise VaultIntegrityError(
            f"Chunk {chunk_index} length {pt_len} exceeds vault chunk size {max_chunk_size}."
        )

    expected_ct_len = pt_len + GCM_TAG_SIZE
    ciphertext = _read_exact(stream, expected_ct_len)
    if len(ciphertext) < expected_ct_len:
        raise VaultIntegrityError(
            f"Vault stream truncated inside chunk {chunk_index} "
            f"(expected {expected_ct_len} bytes, got {len(ciphertext)})."
        )

    is_final = flags == CHUNK_FLAG_FINAL
    nonce = derive_chunk_nonce(base_nonce, chunk_index)
    aad = build_chunk_aad(payload_header_hash, chunk_index, is_final, pt_len)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultIntegrityError(
            f"Authentication tag mismatch at chunk {chunk_index}. "
            "Vault data may be corrupted, tampered, or reordered."
        ) from exc

    return plaintext, is_final


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read up to `n` bytes, looping until `n` bytes are read or EOF is reached."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = stream.read(remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)
