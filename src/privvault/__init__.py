"""privvault: Production-grade in-place recursive folder encryption engine and CLI."""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

from privvault.errors import (
    AuthenticationError,
    FormatError,
    IntegrityError,
    InvalidStateTransitionError,
    PathSafetyError,
    PrivVaultError,
    RecoveryKeyError,
)
from privvault.manifest import restore_manifest_from_backup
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
    RekeyResult,
    UninitializedDir,
    UnlockedVault,
    UnlockResult,
    VaultStatus,
    VerifiedLockedVault,
    get_vault_status,
    inspect_vault,
)

try:
    __version__ = _pkg_version("privvault")
except PackageNotFoundError:  # pragma: no cover - uninstalled source fallback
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
    "RekeyResult",
    "SecretBytes",
    "UninitializedDir",
    "UnlockResult",
    "UnlockedVault",
    "VaultStatus",
    "VerifiedLockedVault",
    "__version__",
    "get_vault_status",
    "inspect_vault",
    "restore_manifest_from_backup",
]
