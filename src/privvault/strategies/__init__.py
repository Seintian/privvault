"""Strategy protocols and concrete implementations for privvault."""

from privvault.strategies.cipher import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    Aes256GcmChunkCipher,
    CipherStats,
    CipherStrategy,
)
from privvault.strategies.execution import (
    ExecutionStrategy,
    FarmExecutor,
    ParallelThreadExecutor,
    SequentialExecutor,
)
from privvault.strategies.kdf import (
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    Argon2idStrategy,
    Argon2Params,
    HkdfRecoveryStrategy,
    KdfStrategy,
)
from privvault.strategies.naming import (
    NamingStrategy,
    ObfuscatedNamingStrategy,
    SuffixNamingStrategy,
    naming_strategy_from_mode,
)

__all__ = [
    "DEFAULT_ARGON2_MEMORY_COST",
    "DEFAULT_ARGON2_PARALLELISM",
    "DEFAULT_ARGON2_TIME_COST",
    "DEFAULT_CHUNK_SIZE",
    "MAX_CHUNK_SIZE",
    "Aes256GcmChunkCipher",
    "Argon2Params",
    "Argon2idStrategy",
    "CipherStats",
    "CipherStrategy",
    "ExecutionStrategy",
    "FarmExecutor",
    "HkdfRecoveryStrategy",
    "KdfStrategy",
    "NamingStrategy",
    "ObfuscatedNamingStrategy",
    "ParallelThreadExecutor",
    "SequentialExecutor",
    "SuffixNamingStrategy",
    "naming_strategy_from_mode",
]
