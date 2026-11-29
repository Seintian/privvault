# privvault

`privvault` is a standalone, cross-platform (Windows, Linux, macOS) **in-place recursive folder encryption** engine and CLI built with Python 3.11+, `cryptography`, and `argon2-cffi`.

It recursively encrypts files inside a target folder **in-place** using **envelope encryption** (Argon2id password slot + 256-bit failover recovery key slot), **per-file HKDF-derived subkeys**, **streaming 64 KiB AES-256-GCM chunks**, **crash-safe atomic replacement**, and a **type-state lifecycle pipeline**.

---

## Installation

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
cd privvault
uv sync --all-extras
uv run privvault --help
```

To install `privvault` globally as a CLI command:

```bash
uv tool install .
```

---

## Quick Start Examples

### Windows

```powershell
# 1. Encrypt a folder recursively in-place (obfuscates filenames to <32-hex>.pvf by default)
#    and save the failover recovery sheet to a separate offline/safe location:
privvault encrypt C:\path\to\secrets --recovery-out C:\Users\you\Documents\secrets-recovery.txt

# 2. Check vault status without entering a password
privvault status C:\path\to\secrets

# 3. Verify manifest HMAC and every .pvf file's AEAD tags without modifying disk
privvault verify C:\path\to\secrets

# 4. Decrypt all .pvf files back to original filenames and contents in-place
privvault decrypt C:\path\to\secrets

# 5. Re-lock an unlocked vault in-place (reuses existing manifest & recovery key)
privvault encrypt C:\path\to\secrets

# 6. Rotate password in-place without re-encrypting any files
privvault passwd C:\path\to\secrets

# 7. Failover recovery if you forget your password (decrypt or reset password)
privvault recover C:\path\to\secrets
```

### Linux / macOS

```bash
# Encrypt in-place (optionally preserve filenames with --keep-names -> <file>.pvf)
privvault encrypt /path/to/secrets --recovery-out ~/secrets-recovery.txt

# Inspect status (passwordless)
privvault status /path/to/secrets

# Verify integrity without modifying files
privvault verify /path/to/secrets

# Decrypt in-place (add --remove-meta to remove .privvault.meta)
privvault decrypt /path/to/secrets

# Decrypt directly with failover recovery key
privvault decrypt /path/to/secrets --use-recovery

# Interactive failover recovery
privvault recover /path/to/secrets
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `privvault encrypt <folder> [--keep-names] [--recovery-out <file>] [--sequential] [--workers N]` | Initializes `.privvault.meta` (for new folders) or authenticates an `unlocked` vault, then recursively encrypts plaintext files in-place with crash-safe atomic replacement. |
| `privvault decrypt <folder> [--use-recovery] [--remove-meta] [--sequential] [--workers N]` | Verifies and decrypts all `.pvf` files in-place back to their original filenames and contents, updating `.privvault.meta` to `unlocked` (or removing it with `--remove-meta`). |
| `privvault verify <folder> [--use-recovery] [--sequential] [--workers N]` | Authenticates `.privvault.meta` HMAC and verifies every `.pvf` file's metadata and chunk AEAD tags without modifying disk. |
| `privvault passwd <folder> [--use-recovery]` | Rotates Key Slot 1 with a fresh Argon2id salt/KEK in-place without re-encrypting any files. |
| `privvault recover <folder> [--action decrypt\|reset-password] [--remove-meta]` | Failover recovery using the 256-bit recovery key: decrypt in-place or reset the password. |
| `privvault status <folder>` | Reports vault state (`uninitialized`, `locked`, `unlocked`), vault ID, naming strategy, encrypted/plaintext file counts, and manifest structural integrity without requiring a password. |

For non-interactive automation, credentials can also be provided via `PRIVVAULT_PASSWORD`, `PRIVVAULT_NEW_PASSWORD`, and `PRIVVAULT_RECOVERY_KEY` environment variables (or `--password` / `--recovery-key`).

---

## Architecture & Cryptographic Design

### 1. Envelope Encryption & Authenticated Manifest (`.privvault.meta`)
- Each vault generates a fresh cryptographically random **256-bit Master DEK** held in `SecretBytes` (mutable `bytearray` explicitly zeroized on context exit).
- **Key Slot 1 (`password`)**: Argon2id (`64 MiB` memory, `3` iterations, `4` lanes, 16-byte random salt) -> 256-bit KEK -> AES-256-GCM wraps the DEK with AAD binding slot type, `vault_id`, and KDF parameters.
- **Key Slot 2 (`recovery`)**: 256-bit random Recovery Key formatted as 14 hyphen-separated Base32 groups (13 key groups + 1 20-bit SHA-256 checksum group) -> HKDF-SHA256 -> 256-bit KEK -> AES-256-GCM wraps the same DEK.
- **Manifest HMAC**: `.privvault.meta` is authenticated with `HMAC-SHA256(DEK, ...)` over all fields (`version`, `vault_id`, `state`, `naming_mode`, `chunk_size`, `slots`). Rotating the password only rewraps Slot 1 and recomputes the manifest HMAC—no files are re-encrypted.

### 2. Per-File Streaming AEAD Format (`.pvf`)
- Every regular file derives a unique **256-bit per-file subkey**:
  `HKDF-SHA256(DEK, salt=16B_file_salt, info=b"privvault-file-v2")`.
- File metadata (`name`, `rel_path`) is encrypted in the `.pvf` header with AES-256-GCM (AAD binds the fixed binary header).
- File contents are encrypted in **64 KiB AES-256-GCM chunks** with per-chunk nonces (`base_nonce XOR chunk_index`) and AAD binding `SHA-256(file_header)`, `chunk_index`, `final_flag`, and `plaintext_len`.
- **Crash-Safe Atomic Replacement & Resume**:
  - Writes to a sibling `.pv.tmp.<rand>` file, flushes + `fsync`s, atomically moves into place (`os.replace`), and only then unlinks the replaced file.
  - Decryption verifies **all** chunk tags and EOF/no-trailing bytes before replacing any file on disk.
  - Skips `.privvault.meta`, `.pv.tmp.*`, already-encrypted `.pvf` files during encrypt, and already-plaintext files during decrypt.

### 3. Type-State Pipeline & Strategy Pattern
- **Type-State Pipeline** (`src/privvault/state.py`):
  - `UninitializedDir` -> `init_and_lock()` -> `LockedVault`
  - `LockedVault` -> `authenticate()` -> `AuthenticatedLockedVault` -> `decrypt_in_place()` (`UnlockedVault` / `UninitializedDir`) | `verify_all()` (`VerifiedLockedVault`) | `rotate_password()` (`LockedVault`)
  - `UnlockedVault` -> `authenticate()` -> `AuthenticatedUnlockedVault` -> `encrypt_in_place()` (`LockedVault`)
  - Illegal transitions raise `InvalidStateTransitionError`.
- **Strategies** (`src/privvault/strategies/`):
  - `KdfStrategy`: `Argon2idStrategy`, `HkdfRecoveryStrategy`
  - `CipherStrategy`: `Aes256GcmChunkCipher`
  - `NamingStrategy`: `ObfuscatedNamingStrategy` (default `<32-hex>.pvf`), `SuffixNamingStrategy` (`--keep-names`)
  - `ExecutionStrategy`: `ParallelThreadExecutor` (default; OpenSSL AES-GCM releases the GIL), `SequentialExecutor` (`--sequential`)

---

## Development & Testing

```bash
uv sync --all-extras
uv run ruff check .
uv run ruff format --check .
uv run pytest -v --cov=privvault
```
