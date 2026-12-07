"""privvault: Production-grade in-place recursive folder encryption engine and CLI."""

from privvault.errors import (
    AuthenticationError,
    FormatError,
    IntegrityError,
    InvalidStateTransitionError,
    PathSafetyError,
    PrivVaultError,
    RecoveryKeyError,
)
from privvault.secret import SecretBytes
from privvault.state import (
    AuthenticatedLockedVault,
    AuthenticatedUnlockedVault,
    Credential,
    InitLockResult,
    LockedVault,
    LockResult,
    OperationSummary,
    PasswordCredential,
    ProgressCallback,
    RecoveryCredential,
    RecoveryRotationResult,
    UninitializedDir,
    UnlockedVault,
    UnlockResult,
    VaultStatus,
    VerifiedLockedVault,
    get_vault_status,
    inspect_vault,
)

__version__ = "0.2.0"

__all__ = [
    "AuthenticatedLockedVault",
    "AuthenticatedUnlockedVault",
    "AuthenticationError",
    "Credential",
    "FormatError",
    "InitLockResult",
    "IntegrityError",
    "InvalidStateTransitionError",
    "LockResult",
    "LockedVault",
    "OperationSummary",
    "PasswordCredential",
    "PathSafetyError",
    "PrivVaultError",
    "ProgressCallback",
    "RecoveryCredential",
    "RecoveryKeyError",
    "RecoveryRotationResult",
    "SecretBytes",
    "UninitializedDir",
    "UnlockResult",
    "UnlockedVault",
    "VaultStatus",
    "VerifiedLockedVault",
    "__version__",
    "get_vault_status",
    "inspect_vault",
]
