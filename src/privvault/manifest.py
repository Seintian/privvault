"""Authenticated vault manifest (`.privvault.meta`) and envelope key-slot management."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from privvault.errors import AuthenticationError, FormatError, PathSafetyError
from privvault.path_safety import (
    MANIFEST_BACKUP_FILENAME,
    MANIFEST_FILENAME,
    atomic_write_bytes,
    open_no_follow,
)
from privvault.recovery import parse_recovery_key
from privvault.secret import SecretBytes
from privvault.strategies.cipher import DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, NONCE_SIZE
from privvault.strategies.kdf import (
    SALT_SIZE,
    Argon2idStrategy,
    HkdfRecoveryStrategy,
)
from privvault.strategies.naming import NamingMode

MANIFEST_VERSION = 2
DEK_SIZE = 32  # 256-bit
VAULT_ID_SIZE = 16  # 128-bit
MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB safety cap
_VAULT_ID_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
_TREE_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{64}$")

VaultStateName = Literal["locked", "unlocked"]


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_dek() -> SecretBytes:
    """Generate a cryptographically random 256-bit Master DEK wrapped in SecretBytes."""
    return SecretBytes(os.urandom(DEK_SIZE))


@dataclass(frozen=True, slots=True)
class VaultManifest:
    """Authenticated manifest stored at `<vault_dir>/.privvault.meta`."""

    version: int
    vault_id: str
    state: VaultStateName
    naming_mode: NamingMode
    chunk_size: int
    slots: dict[str, dict[str, Any]]
    hmac_sha256: str
    tree_digest: str | None = None

    def body_dict(self) -> dict[str, Any]:
        """Return the unsigned manifest body dictionary used for HMAC calculation."""
        body: dict[str, Any] = {
            "version": self.version,
            "vault_id": self.vault_id,
            "state": self.state,
            "naming_mode": self.naming_mode,
            "chunk_size": self.chunk_size,
            "slots": self.slots,
        }
        if self.tree_digest is not None:
            body["tree_digest"] = self.tree_digest
        return body

    def to_dict(self) -> dict[str, Any]:
        """Return the full serializable manifest dictionary including HMAC."""
        data = self.body_dict()
        data["hmac_sha256"] = self.hmac_sha256
        return data

    def to_json_bytes(self) -> bytes:
        """Serialize the manifest as human-readable canonical JSON bytes."""
        return (json.dumps(self.to_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")


def _compute_manifest_hmac(body: dict[str, Any], dek: bytes) -> str:
    canonical = _canonical_json(body)
    digest = hmac.new(dek, b"privvault:v2:manifest" + canonical, hashlib.sha256).digest()
    return _b64e(digest)


def _slot_aad(slot_name: str, vault_id: str, kdf_meta: dict[str, Any]) -> bytes:
    return (
        f"privvault:v2:slot:{slot_name}:{vault_id}".encode("ascii")
        + b":"
        + _canonical_json(kdf_meta)
    )


def _build_password_slot(
    dek: bytes,
    password: str,
    vault_id: str,
    kdf: Argon2idStrategy,
) -> dict[str, Any]:
    if not password:
        raise ValueError("Password must not be empty.")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    kdf_meta = kdf.metadata(salt)
    aad = _slot_aad("password", vault_id, kdf_meta)
    with kdf.derive_kek(password.encode("utf-8"), salt) as kek:
        wrapped = AESGCM(kek.expose()).encrypt(nonce, dek, aad)
    return {
        **kdf_meta,
        "nonce": _b64e(nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def _build_recovery_slot(
    dek: bytes,
    recovery_raw: bytes,
    vault_id: str,
    kdf: HkdfRecoveryStrategy,
) -> dict[str, Any]:
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    kdf_meta = kdf.metadata(salt)
    aad = _slot_aad("recovery", vault_id, kdf_meta)
    with kdf.derive_kek(recovery_raw, salt) as kek:
        wrapped = AESGCM(kek.expose()).encrypt(nonce, dek, aad)
    return {
        **kdf_meta,
        "nonce": _b64e(nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def create_manifest(
    dek: SecretBytes,
    password: str,
    recovery_raw: SecretBytes,
    *,
    state: VaultStateName = "unlocked",
    naming_mode: NamingMode = "obfuscated",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    password_kdf: Argon2idStrategy | None = None,
    recovery_kdf: HkdfRecoveryStrategy | None = None,
    vault_id: str | None = None,
    tree_digest: str | None = None,
) -> VaultManifest:
    """Create a new authenticated VaultManifest with Password and Recovery key slots."""
    if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be between 1 and {MAX_CHUNK_SIZE}.")
    if naming_mode not in ("obfuscated", "suffix"):
        raise ValueError(f"Unsupported naming_mode: {naming_mode!r}")

    resolved_vault_id = vault_id if vault_id is not None else os.urandom(VAULT_ID_SIZE).hex()
    pw_kdf = password_kdf or Argon2idStrategy()
    rec_kdf = recovery_kdf or HkdfRecoveryStrategy()
    dek_bytes = dek.expose()

    slots = {
        "password": _build_password_slot(dek_bytes, password, resolved_vault_id, pw_kdf),
        "recovery": _build_recovery_slot(
            dek_bytes, recovery_raw.expose(), resolved_vault_id, rec_kdf
        ),
    }
    body: dict[str, Any] = {
        "version": MANIFEST_VERSION,
        "vault_id": resolved_vault_id,
        "state": state,
        "naming_mode": naming_mode,
        "chunk_size": chunk_size,
        "slots": slots,
    }
    if tree_digest is not None:
        body["tree_digest"] = tree_digest
    mac = _compute_manifest_hmac(body, dek_bytes)
    return VaultManifest(
        version=MANIFEST_VERSION,
        vault_id=resolved_vault_id,
        state=state,
        naming_mode=naming_mode,
        chunk_size=chunk_size,
        slots=slots,
        hmac_sha256=mac,
        tree_digest=tree_digest,
    )


def verify_manifest_hmac(manifest: VaultManifest, dek: SecretBytes) -> None:
    """Verify the full-manifest HMAC-SHA256 using the Master DEK."""
    expected = _compute_manifest_hmac(manifest.body_dict(), dek.expose())
    if not hmac.compare_digest(expected, manifest.hmac_sha256):
        raise AuthenticationError(
            "Vault manifest HMAC verification failed. `.privvault.meta` may have been tampered."
        )


def unwrap_dek_with_password(manifest: VaultManifest, password: str) -> SecretBytes:
    """Unwrap the Master DEK from Slot 1 using `password` and verify the manifest HMAC."""
    try:
        slot = manifest.slots["password"]
        kdf = Argon2idStrategy.from_metadata(slot)
        salt = _b64d(slot["salt"])
        nonce = _b64d(slot["nonce"])
        wrapped = _b64d(slot["wrapped_dek"])
        kdf_meta = kdf.metadata(salt)
    except FormatError:
        raise
    except Exception as exc:
        raise FormatError("Malformed password key slot in `.privvault.meta`.") from exc

    if not password:
        raise AuthenticationError("Authentication failed: empty password.")

    aad = _slot_aad("password", manifest.vault_id, kdf_meta)
    with kdf.derive_kek(password.encode("utf-8"), salt) as kek:
        try:
            raw_dek = AESGCM(kek.expose()).decrypt(nonce, wrapped, aad)
        except InvalidTag as exc:
            raise AuthenticationError(
                "Authentication failed: incorrect password or tampered manifest."
            ) from exc

    if len(raw_dek) != DEK_SIZE:
        raise FormatError("Unwrapped DEK has invalid byte length.")

    dek = SecretBytes(raw_dek)
    try:
        verify_manifest_hmac(manifest, dek)
    except BaseException:
        dek.zeroize()
        raise
    return dek


def unwrap_dek_with_recovery_key(manifest: VaultManifest, recovery_key: str) -> SecretBytes:
    """Unwrap the Master DEK from Slot 2 using `recovery_key` and verify the manifest HMAC."""
    with parse_recovery_key(recovery_key) as recovery_raw:
        try:
            slot = manifest.slots["recovery"]
            kdf = HkdfRecoveryStrategy.from_metadata(slot)
            salt = _b64d(slot["salt"])
            nonce = _b64d(slot["nonce"])
            wrapped = _b64d(slot["wrapped_dek"])
            kdf_meta = kdf.metadata(salt)
        except FormatError:
            raise
        except Exception as exc:
            raise FormatError("Malformed recovery key slot in `.privvault.meta`.") from exc

        aad = _slot_aad("recovery", manifest.vault_id, kdf_meta)
        with kdf.derive_kek(recovery_raw.expose(), salt) as kek:
            try:
                raw_dek = AESGCM(kek.expose()).decrypt(nonce, wrapped, aad)
            except InvalidTag as exc:
                raise AuthenticationError(
                    "Authentication failed: incorrect recovery key or tampered manifest."
                ) from exc

    if len(raw_dek) != DEK_SIZE:
        raise FormatError("Unwrapped DEK has invalid byte length.")

    dek = SecretBytes(raw_dek)
    try:
        verify_manifest_hmac(manifest, dek)
    except BaseException:
        dek.zeroize()
        raise
    return dek


def with_state(
    manifest: VaultManifest,
    new_state: VaultStateName,
    dek: SecretBytes,
    *,
    tree_digest: str | None = None,
) -> VaultManifest:
    """Return a new VaultManifest with updated `state` and optional `tree_digest`."""
    body = manifest.body_dict()
    body["state"] = new_state
    if tree_digest is not None:
        body["tree_digest"] = tree_digest
    elif new_state == "unlocked":
        body.pop("tree_digest", None)
    final_digest = None if new_state == "unlocked" else (tree_digest or manifest.tree_digest)
    mac = _compute_manifest_hmac(body, dek.expose())
    return VaultManifest(
        version=manifest.version,
        vault_id=manifest.vault_id,
        state=new_state,
        naming_mode=manifest.naming_mode,
        chunk_size=manifest.chunk_size,
        slots=manifest.slots,
        hmac_sha256=mac,
        tree_digest=final_digest,
    )


def with_rotated_password(
    manifest: VaultManifest,
    dek: SecretBytes,
    new_password: str,
    *,
    password_kdf: Argon2idStrategy | None = None,
) -> VaultManifest:
    """Rewrap Key Slot 1 with `new_password` and recompute manifest HMAC without touching files."""
    if not new_password:
        raise ValueError("New password must not be empty.")
    kdf = password_kdf or Argon2idStrategy.from_metadata(manifest.slots["password"])
    new_slots = dict(manifest.slots)
    new_slots["password"] = _build_password_slot(dek.expose(), new_password, manifest.vault_id, kdf)
    body = manifest.body_dict()
    body["slots"] = new_slots
    mac = _compute_manifest_hmac(body, dek.expose())
    return VaultManifest(
        version=manifest.version,
        vault_id=manifest.vault_id,
        state=manifest.state,
        naming_mode=manifest.naming_mode,
        chunk_size=manifest.chunk_size,
        slots=new_slots,
        hmac_sha256=mac,
        tree_digest=manifest.tree_digest,
    )


def with_rotated_recovery_key(
    manifest: VaultManifest,
    dek: SecretBytes,
    new_recovery_raw: SecretBytes,
    *,
    recovery_kdf: HkdfRecoveryStrategy | None = None,
) -> VaultManifest:
    """Rewrap Key Slot 2 with `new_recovery_raw` and recompute manifest HMAC."""
    kdf = recovery_kdf or HkdfRecoveryStrategy.from_metadata(manifest.slots["recovery"])
    new_slots = dict(manifest.slots)
    new_slots["recovery"] = _build_recovery_slot(
        dek.expose(), new_recovery_raw.expose(), manifest.vault_id, kdf
    )
    body = manifest.body_dict()
    body["slots"] = new_slots
    mac = _compute_manifest_hmac(body, dek.expose())
    return VaultManifest(
        version=manifest.version,
        vault_id=manifest.vault_id,
        state=manifest.state,
        naming_mode=manifest.naming_mode,
        chunk_size=manifest.chunk_size,
        slots=new_slots,
        hmac_sha256=mac,
        tree_digest=manifest.tree_digest,
    )


def manifest_path(vault_dir: Path) -> Path:
    """Return the path to `.privvault.meta` inside `vault_dir`."""
    return vault_dir / MANIFEST_FILENAME


def manifest_backup_path(vault_dir: Path) -> Path:
    """Return the path to `.privvault.meta.bak` inside `vault_dir`."""
    return vault_dir / MANIFEST_BACKUP_FILENAME


def write_manifest_atomic(vault_dir: Path, manifest: VaultManifest) -> Path:
    """Atomically write `.privvault.meta` and its `.privvault.meta.bak` redundancy copy."""
    payload = manifest.to_json_bytes()
    primary = atomic_write_bytes(manifest_path(vault_dir), payload, fsync_dir=True)
    atomic_write_bytes(manifest_backup_path(vault_dir), payload, fsync_dir=True)
    return primary


def restore_manifest_from_backup(vault_dir: Path) -> VaultManifest:
    """Validate `.privvault.meta.bak` and atomically restore it to `.privvault.meta`."""
    bak = manifest_backup_path(vault_dir)
    manifest = _read_manifest_file(bak)
    atomic_write_bytes(manifest_path(vault_dir), manifest.to_json_bytes(), fsync_dir=True)
    return manifest


def _validate_slot_structure(slot_name: str, slot: Any) -> None:
    """Parse-don't-validate check for a key slot dictionary during `read_manifest()`."""
    if not isinstance(slot, dict):
        raise ValueError(f"Key slot '{slot_name}' must be a JSON object.")
    if slot_name == "password":
        Argon2idStrategy.from_metadata(slot)
    elif slot_name == "recovery":
        HkdfRecoveryStrategy.from_metadata(slot)
    salt_raw = slot.get("salt")
    nonce_raw = slot.get("nonce")
    wrapped_raw = slot.get("wrapped_dek")
    if (
        not isinstance(salt_raw, str)
        or not isinstance(nonce_raw, str)
        or not isinstance(wrapped_raw, str)
    ):
        raise ValueError(f"Key slot '{slot_name}' is missing required string fields.")
    if len(_b64d(salt_raw)) < 8:
        raise ValueError(f"Key slot '{slot_name}' has invalid salt length.")
    if len(_b64d(nonce_raw)) != NONCE_SIZE:
        raise ValueError(f"Key slot '{slot_name}' has invalid nonce length.")
    if len(_b64d(wrapped_raw)) < DEK_SIZE + 16:
        raise ValueError(f"Key slot '{slot_name}' has invalid wrapped_dek length.")


def _read_manifest_file(path: Path) -> VaultManifest:
    """Read and structurally validate a manifest JSON file using `open_no_follow`."""
    if path.is_symlink():
        raise PathSafetyError(f"Vault manifest must not be a symlink: {path}")
    if not path.is_file():
        raise FormatError(f"Vault manifest not found: {path}")

    with open_no_follow(path) as f_in:
        raw_bytes = f_in.read(MAX_MANIFEST_BYTES + 1)
    if len(raw_bytes) > MAX_MANIFEST_BYTES:
        raise FormatError("Vault manifest exceeds maximum allowed size.")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Manifest root must be a JSON object.")

        raw_version = parsed["version"]
        if isinstance(raw_version, bool) or not isinstance(raw_version, int):
            raise ValueError("Manifest version must be an integer.")
        version = raw_version
        if version != MANIFEST_VERSION:
            raise FormatError(f"Unsupported vault manifest version: {version}.")

        vault_id = parsed["vault_id"]
        if not isinstance(vault_id, str) or not _VAULT_ID_RE.match(vault_id):
            raise ValueError("Missing or invalid hex vault_id.")

        state = parsed["state"]
        if state not in ("locked", "unlocked"):
            raise ValueError(f"Invalid vault state: {state!r}")

        naming_mode = parsed["naming_mode"]
        if naming_mode not in ("obfuscated", "suffix"):
            raise ValueError(f"Invalid naming_mode: {naming_mode!r}")

        raw_chunk_size = parsed["chunk_size"]
        if isinstance(raw_chunk_size, bool) or not isinstance(raw_chunk_size, int):
            raise ValueError("Manifest chunk_size must be an integer.")
        chunk_size = raw_chunk_size
        if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
            raise ValueError(f"Invalid chunk_size: {chunk_size}")

        slots = parsed["slots"]
        if not isinstance(slots, dict) or "password" not in slots or "recovery" not in slots:
            raise ValueError("Missing required key slots ('password' and 'recovery').")
        _validate_slot_structure("password", slots["password"])
        _validate_slot_structure("recovery", slots["recovery"])

        raw_tree_digest = parsed.get("tree_digest")
        tree_digest: str | None = None
        if raw_tree_digest is not None:
            if not isinstance(raw_tree_digest, str) or not _TREE_DIGEST_RE.match(raw_tree_digest):
                raise ValueError("Invalid tree_digest (expected 64 hex chars).")
            tree_digest = raw_tree_digest.lower()

        hmac_sha256 = parsed["hmac_sha256"]
        if not isinstance(hmac_sha256, str) or len(_b64d(hmac_sha256)) != 32:
            raise ValueError("Invalid hmac_sha256.")
    except FormatError:
        raise
    except Exception as exc:
        raise FormatError(f"Malformed vault manifest at {path}: {exc}") from exc

    return VaultManifest(
        version=version,
        vault_id=vault_id,
        state=state,
        naming_mode=naming_mode,
        chunk_size=chunk_size,
        slots=slots,
        hmac_sha256=hmac_sha256,
        tree_digest=tree_digest,
    )


def read_manifest(vault_dir: Path) -> VaultManifest:
    """Read and structurally validate `.privvault.meta` without requiring a password."""
    path = manifest_path(vault_dir)
    try:
        return _read_manifest_file(path)
    except FormatError as exc:
        bak = manifest_backup_path(vault_dir)
        if bak.is_file() and not bak.is_symlink():
            raise FormatError(
                f"{exc} (A backup manifest exists at '{bak.name}'; "
                "restore it if the primary manifest was corrupted.)"
            ) from exc
        raise
