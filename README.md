# privvault

`privvault` is a standalone, cross-platform (Windows, Linux, macOS) **in-place recursive folder encryption** engine and CLI built with Python 3.11+, `cryptography`, and `argon2-cffi`.

It recursively encrypts files inside a target folder **in-place** using **envelope encryption** (Argon2id password slot + 256-bit failover recovery key slot), **per-file HKDF-derived subkeys**, **streaming 64 KiB AES-256-GCM chunks**, **crash-safe atomic replacement**, and a **type-state lifecycle pipeline**.

---

## Installation

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
cd privvault
uv sync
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
| `privvault encrypt <folder> [--keep-names] [--recovery-out <file>] [--shred] [--force] [--sequential] [--workers N] [-q]` | Initializes `.privvault.meta` (for new folders) or authenticates an `unlocked` vault, then recursively encrypts plaintext files in-place with crash-safe atomic replacement. `--shred` overwrites plaintext originals with a NIST SP 800-88 single zero pass + `fsync` before unlinking. |
| `privvault decrypt <folder> [--use-recovery] [--remove-meta] [--force] [--sequential] [--workers N] [-q]` | Verifies the manifest HMAC, optional `tree_digest`, and all `.pvf` AEAD tags, then decrypts files in-place back to their original filenames and contents, updating `.privvault.meta` to `unlocked` (or removing it with `--remove-meta`). |
| `privvault verify <folder> [--use-recovery] [--sequential] [--workers N] [-q]` | Authenticates `.privvault.meta` HMAC, checks the `tree_digest` against the on-disk `.pvf` set, and verifies every `.pvf` file's metadata, directory binding, and chunk AEAD tags without modifying disk. |
| `privvault passwd <folder> [--use-recovery] [--rekey] [--recovery-out <file>] [--force] [--sequential] [--workers N] [-q]` | Rotates Key Slot 1 with a fresh Argon2id salt/KEK in-place without re-encrypting files, or with `--rekey` generates a new Master DEK + recovery key and performs a crash-safe two-phase staged re-encryption of all `.pvf` files. |
| `privvault rotate-recovery <folder> [--use-recovery] [--recovery-out <file>] [--force] [-q]` | Rotates Key Slot 2 with a fresh 256-bit recovery key in-place without re-encrypting any files. |
| `privvault recover <folder> [--action decrypt\|reset-password] [--restore-backup] [--remove-meta] [--force] [-q]` | Failover recovery using the 256-bit recovery key: decrypt in-place, reset the password, or restore a missing/corrupted `.privvault.meta` from `.privvault.meta.bak` (`--restore-backup`). |
| `privvault status <folder> [--json]` | Reports vault state (`uninitialized`, `locked`, `unlocked`), vault ID, naming strategy, encrypted/plaintext file counts, and manifest structural integrity without requiring a password. |

For non-interactive automation, prefer `--password-stdin`, `--new-password-stdin`, or `--recovery-key-stdin` (or `PRIVVAULT_PASSWORD`, `PRIVVAULT_NEW_PASSWORD`, and `PRIVVAULT_RECOVERY_KEY` environment variables). Avoid `--password`, `--new-password`, and `--recovery-key` CLI flags on shared multi-user machines, as arguments can be visible in process listings and shell history.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Domain/validation/authentication/integrity/state error |
| `2` | Invalid or corrupted `.privvault.meta` manifest (`status`) |
| `3` | Storage/media I/O error (e.g. `EIO`, `ENOSPC`, broken pipe) |
| `4` | Unexpected internal error (re-run with `--debug` for traceback) |
| `130` | Interrupted by user (`Ctrl+C`) |

---

## Architecture & Cryptographic Design

### 1. Envelope Encryption & Authenticated Manifest (`.privvault.meta`)
- Each vault generates a fresh cryptographically random **256-bit Master DEK** held in `SecretBytes` (mutable `bytearray` explicitly zeroized on context exit).
- **Key Slot 1 (`password`)**: Argon2id (`64 MiB` memory, `3` iterations, `4` lanes, 16-byte random salt) -> 256-bit KEK -> AES-256-GCM wraps the DEK with AAD binding slot type, `vault_id`, and KDF parameters.
- **Key Slot 2 (`recovery`)**: 256-bit random Recovery Key formatted as 14 hyphen-separated Base32 groups (13 key groups + 1 20-bit SHA-256 checksum group) -> HKDF-SHA256 -> 256-bit KEK -> AES-256-GCM wraps the same DEK.
- **Manifest HMAC & Backup**: `.privvault.meta` is authenticated with `HMAC-SHA256(DEK, ...)` over all fields (`version`, `vault_id`, `state`, `naming_mode`, `chunk_size`, `slots`, and `tree_digest`). Each manifest update also maintains a `.privvault.meta.bak` backup (restorable via `privvault recover --restore-backup`), and mutating operations acquire an exclusive `.privvault.lock` process lock. Rotating only the password rewraps Slot 1 and recomputes the manifest HMAC without re-encrypting files; `passwd --rekey` performs a two-phase staged re-encryption under a fresh Master DEK and recovery key.

### 2. Per-File Streaming AEAD Format (`.pvf`)
- Every regular file derives a unique **256-bit per-file subkey**:
  `HKDF-SHA256(DEK, salt=16B_file_salt, info=b"privvault-file-v2")`.
- File metadata (`name`, `rel_path`) is encrypted in the `.pvf` header with AES-256-GCM (AAD binds the fixed binary header).
- File contents are encrypted in **64 KiB AES-256-GCM chunks** with per-chunk nonces (`base_nonce XOR chunk_index`) and AAD binding `SHA-256(file_header)`, `chunk_index`, `final_flag`, and `plaintext_len`.
- **Crash-Safe Atomic Replacement & Resume**:
  - Writes to a sibling `.pv.tmp.<rand>` file, flushes + `fsync`s, atomically moves into place (`os.replace`), and only then unlinks the replaced file.
  - Decryption verifies **all** chunk tags and EOF/no-trailing bytes before replacing any file on disk.
  - Skips `.privvault.meta`, `.privvault.meta.bak`, `.privvault.lock`, `.pv.tmp.*`, already-encrypted `.pvf` files during encrypt, and already-plaintext files during decrypt.
  - Guards against system paths, cloud-sync directories (overrideable with `--force`), symlink traversal (`O_NOFOLLOW` on POSIX), and terminal escape-sequence injection in filenames.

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

## Understanding `.privvault.meta`

Every initialized vault contains a single manifest file at `<vault_dir>/.privvault.meta`. It is intentionally stored as **readable UTF-8 JSON** (with LF line endings), following the same design principle as **LUKS2** disk encryption headers and **KeePassXC** (`.kdbx`) database headers.

### Exact JSON Format

```json
{
  "chunk_size": 65536,
  "hmac_sha256": "<base64 32-byte HMAC-SHA256 over the canonical manifest body>",
  "naming_mode": "obfuscated",
  "slots": {
    "password": {
      "kdf": "argon2id",
      "memory_cost": 65536,
      "nonce": "<base64 12-byte AES-GCM nonce>",
      "parallelism": 4,
      "salt": "<base64 16-byte random salt>",
      "time_cost": 3,
      "wrapped_dek": "<base64 48-byte AES-256-GCM ciphertext + 16-byte tag>"
    },
    "recovery": {
      "kdf": "hkdf-sha256",
      "nonce": "<base64 12-byte AES-GCM nonce>",
      "salt": "<base64 16-byte random salt>",
      "wrapped_dek": "<base64 48-byte AES-256-GCM ciphertext + 16-byte tag>"
    }
  },
  "state": "locked",
  "tree_digest": "<hex SHA-256 digest authenticating the locked .pvf file set>",
  "vault_id": "<32-hex 128-bit random vault identifier>",
  "version": 2
}
```

### What It Contains

| Field | Purpose |
| --- | --- |
| `version` | Manifest schema version (`2`). |
| `vault_id` | Random 128-bit hex identifier bound into every key slot's AES-GCM AAD to prevent cross-vault slot swapping. |
| `state` | Current lifecycle state (`"locked"` or `"unlocked"`), enabling `privvault status` without a password. |
| `tree_digest` | Optional SHA-256 digest over the sorted `(relative_path, header_hash)` pairs of all locked `.pvf` files, detecting whole-file deletion or omission attacks before decryption. |
| `naming_mode` | Filename encryption strategy (`"obfuscated"` or `"suffix"`). |
| `chunk_size` | Streaming AEAD plaintext chunk size in bytes (default `65536` = 64 KiB). |
| `slots.password` | Argon2id parameters (`memory_cost`, `time_cost`, `parallelism`), random 16-byte `salt`, 12-byte `nonce`, and AES-256-GCM `wrapped_dek` (32-byte Master DEK + 16-byte GCM tag). |
| `slots.recovery` | HKDF-SHA256 `salt`, 12-byte `nonce`, and AES-256-GCM `wrapped_dek` wrapping the same Master DEK for the 256-bit failover recovery key. |
| `hmac_sha256` | Full-manifest `HMAC-SHA256(DEK, "privvault:v2:manifest" || canonical_json(body))` authenticating every field against tampering or parameter downgrade attacks. |

### Why It Is Readable & Why It Leaks Zero Secrets

- **Why readable?** Just like a LUKS2 header or KeePassXC `.kdbx` header, a decryption client must read the KDF algorithm, cost parameters, random salts, nonces, and wrapped key slots *before* it has the Master DEK—otherwise it cannot derive the KEK from your password or recovery key to unlock the vault. Keeping it in canonical JSON also enables passwordless inspection (`privvault status`) and seamless cross-platform portability between Windows, Linux, and macOS.
- **Zero secret or content leakage:** `.privvault.meta` contains **no** password, **no** recovery key, **no** plaintext Master DEK, **no** filenames, **no** directory listing, **no** file counts, and **no** file contents. An attacker who reads `.privvault.meta` sees only public cryptographic parameters (salts, nonces, KDF settings) and two AES-256-GCM ciphertexts (`wrapped_dek`) that are computationally indistinguishable from random bytes without your password (protected by 64 MiB Argon2id) or 256-bit recovery key.
- **Tamper detection:** Any modification to `.privvault.meta`—including flipping `state`, altering `naming_mode`/`chunk_size`, or downgrading Argon2id cost parameters—breaks the slot AES-GCM AAD tag and/or the `hmac_sha256` check, causing `privvault` to abort before touching any files.

### Cross-Platform Portability (Windows <-> Linux <-> macOS)

- `.privvault.meta` is always written in UTF-8 with LF (`\n`) line endings, and HMAC verification operates on whitespace-independent canonical JSON.
- Inside every `.pvf` encrypted file header, relative paths (`rel_path`) are normalized to POSIX `/` separators and UTF-8 JSON, so a folder encrypted on Windows can be moved to Linux (or vice versa) and verified or decrypted identically—including nested subdirectories and Unicode filenames.

---

## Development & Testing

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests benchmarks
uv run pytest -v --cov=privvault --cov-fail-under=95
uv run python benchmarks/run_benchmarks.py --quick
```

See [SECURITY.md](SECURITY.md) for the threat model, known limitations, and vulnerability reporting policy. Licensed under [GNU GPL v3.0](LICENSE).
