"""Key Derivation Function (KDF) strategies for password and recovery key slots."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from privvault.errors import FormatError, PrivVaultError
from privvault.secret import SecretBytes

KEK_SIZE = 32  # 256-bit
SALT_SIZE = 16  # 128-bit

# Production Argon2id defaults: 64 MiB memory, 3 iterations, 4 lanes
DEFAULT_ARGON2_MEMORY_COST = 65536  # KiB (64 MiB)
DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_PARALLELISM = 4

# Conservative upper bounds to prevent OOM / CPU DoS from untrusted `.privvault.meta` files
MAX_ARGON2_MEMORY_COST = 4 * 1024 * 1024  # 4 GiB in KiB
MAX_ARGON2_TIME_COST = 100
MAX_ARGON2_PARALLELISM = 64

RECOVERY_HKDF_INFO = b"privvault:v2:recovery-kek"


@runtime_checkable
class KdfStrategy(Protocol):
    """Strategy interface for deriving a 256-bit KEK from secret material and salt."""

    @property
    def name(self) -> str:
        """Canonical identifier stored in the vault manifest."""
        ...

    def derive_kek(self, secret: bytes, salt: bytes) -> SecretBytes:
        """Derive a 256-bit Key Encryption Key wrapped in SecretBytes."""
        ...

    def metadata(self, salt: bytes) -> dict[str, Any]:
        """Return canonical KDF metadata dictionary for manifest serialization."""
        ...


@dataclass(frozen=True, slots=True)
class Argon2Params:
    """Parameters for Argon2id password key derivation."""

    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST
    time_cost: int = DEFAULT_ARGON2_TIME_COST
    parallelism: int = DEFAULT_ARGON2_PARALLELISM

    def __post_init__(self) -> None:
        if isinstance(self.memory_cost, bool) or not isinstance(self.memory_cost, int):
            raise ValueError("Argon2id memory_cost must be an integer.")
        if isinstance(self.time_cost, bool) or not isinstance(self.time_cost, int):
            raise ValueError("Argon2id time_cost must be an integer.")
        if isinstance(self.parallelism, bool) or not isinstance(self.parallelism, int):
            raise ValueError("Argon2id parallelism must be an integer.")
        if self.memory_cost < 8 or self.memory_cost > MAX_ARGON2_MEMORY_COST:
            raise ValueError(
                f"Argon2id memory_cost must be between 8 and {MAX_ARGON2_MEMORY_COST} KiB."
            )
        if self.time_cost < 1 or self.time_cost > MAX_ARGON2_TIME_COST:
            raise ValueError(f"Argon2id time_cost must be between 1 and {MAX_ARGON2_TIME_COST}.")
        if self.parallelism < 1 or self.parallelism > MAX_ARGON2_PARALLELISM:
            raise ValueError(
                f"Argon2id parallelism must be between 1 and {MAX_ARGON2_PARALLELISM}."
            )
        if self.memory_cost < 8 * self.parallelism:
            raise ValueError(
                f"Argon2id memory_cost ({self.memory_cost}) must be >= 8 * parallelism "
                f"({8 * self.parallelism})."
            )


class Argon2idStrategy:
    """Argon2id KDF strategy for user passwords."""

    def __init__(self, params: Argon2Params | None = None) -> None:
        self._params = params or Argon2Params()

    @property
    def name(self) -> str:
        return "argon2id"

    @property
    def params(self) -> Argon2Params:
        return self._params

    def derive_kek(self, secret: bytes, salt: bytes) -> SecretBytes:
        if not secret:
            raise ValueError("Password secret must not be empty.")
        if len(salt) < 8:
            raise ValueError("Salt must be at least 8 bytes.")
        try:
            raw_kek = hash_secret_raw(
                secret=secret,
                salt=salt,
                time_cost=self._params.time_cost,
                memory_cost=self._params.memory_cost,
                parallelism=self._params.parallelism,
                hash_len=KEK_SIZE,
                type=Type.ID,
            )
        except HashingError as exc:
            raise PrivVaultError(f"Argon2id key derivation failed: {exc}") from exc
        return SecretBytes(raw_kek)

    def metadata(self, salt: bytes) -> dict[str, Any]:
        return {
            "kdf": self.name,
            "salt": base64.b64encode(salt).decode("ascii"),
            "memory_cost": self._params.memory_cost,
            "time_cost": self._params.time_cost,
            "parallelism": self._params.parallelism,
        }

    @classmethod
    def from_metadata(cls, meta: dict[str, Any]) -> Argon2idStrategy:
        if meta.get("kdf") != "argon2id":
            raise FormatError(f"Unsupported password slot KDF: {meta.get('kdf')!r}")
        try:
            mem = meta["memory_cost"]
            time_c = meta["time_cost"]
            par = meta["parallelism"]
            if (
                isinstance(mem, bool)
                or not isinstance(mem, int)
                or isinstance(time_c, bool)
                or not isinstance(time_c, int)
                or isinstance(par, bool)
                or not isinstance(par, int)
            ):
                raise ValueError("Argon2id parameters must be integers.")
            params = Argon2Params(
                memory_cost=mem,
                time_cost=time_c,
                parallelism=par,
            )
        except Exception as exc:
            raise FormatError("Malformed Argon2id KDF metadata.") from exc
        return cls(params=params)


class HkdfRecoveryStrategy:
    """HKDF-SHA256 KDF strategy for high-entropy 256-bit recovery keys."""

    def __init__(self, info: bytes = RECOVERY_HKDF_INFO) -> None:
        self._info = info

    @property
    def name(self) -> str:
        return "hkdf-sha256"

    def derive_kek(self, secret: bytes, salt: bytes) -> SecretBytes:
        if len(secret) != KEK_SIZE:
            raise ValueError(f"Recovery secret must be exactly {KEK_SIZE} bytes.")
        if len(salt) < 8:
            raise ValueError("Salt must be at least 8 bytes.")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEK_SIZE,
            salt=salt,
            info=self._info,
        )
        return SecretBytes(hkdf.derive(secret))

    def metadata(self, salt: bytes) -> dict[str, Any]:
        return {
            "kdf": self.name,
            "salt": base64.b64encode(salt).decode("ascii"),
        }

    @classmethod
    def from_metadata(cls, meta: dict[str, Any]) -> HkdfRecoveryStrategy:
        if meta.get("kdf") != "hkdf-sha256":
            raise FormatError(f"Unsupported recovery slot KDF: {meta.get('kdf')!r}")
        return cls()
