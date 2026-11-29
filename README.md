# privvault

`privvault` is a standalone, cross-platform (Windows, Linux, macOS) folder encryption CLI tool built with Python 3.11+, `cryptography`, and `argon2-cffi`.

It packs an entire folder into a single authenticated `.pvault` file—hiding filenames, directory structure, and file counts—and uses **envelope encryption** with both a **password key slot** and a **failover recovery key slot**.

---

## Installation

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
# Clone / enter the repository
cd privvault

# Create virtual environment and install dependencies
uv sync

# Run via uv
uv run privvault --help
```

To install `privvault` globally as a CLI command (so you can run `privvault` from anywhere):

```bash
uv tool install .
```

---

## Quick Start Examples

### Windows (e.g., protecting `J:\protected`)

```powershell
# 1. Encrypt J:\protected -> J:\protected.pvault and save a printable recovery sheet
#    to a separate safe location (NOT on J:\ next to the vault!).
privvault encrypt J:\protected -o J:\protected.pvault --recovery-out C:\Users\you\Documents\protected-recovery.txt

#    (Optional) Delete the unencrypted source folder automatically AFTER verification:
privvault encrypt J:\protected -o J:\protected.pvault --recovery-out C:\Users\you\Documents\protected-recovery.txt --delete-source

# 2. Verify vault integrity without writing any plaintext to disk
privvault verify J:\protected.pvault

# 3. Decrypt back to a folder
privvault decrypt J:\protected.pvault -o J:\protected

# 4. Change the vault password (fast: rewraps key slot without re-encrypting data)
privvault passwd J:\protected.pvault

# 5. Failover recovery if you forget your password (decrypt or reset password)
privvault recover J:\protected.pvault
```

### Linux / macOS (e.g., protecting `/mnt/usb/protected`)

```bash
# 1. Encrypt /mnt/usb/protected -> /mnt/usb/protected.pvault
privvault encrypt /mnt/usb/protected -o /mnt/usb/protected.pvault --recovery-out ~/protected-recovery.txt

#    (Optional) Delete the unencrypted source folder AFTER verification passes:
privvault encrypt /mnt/usb/protected -o /mnt/usb/protected.pvault --recovery-out ~/protected-recovery.txt --delete-source

# 2. Verify integrity without extracting plaintext
privvault verify /mnt/usb/protected.pvault

# 3. Decrypt using your password
privvault decrypt /mnt/usb/protected.pvault -o /mnt/usb/protected

# 4. Decrypt directly with the failover recovery key
privvault decrypt /mnt/usb/protected.pvault -o /mnt/usb/protected --use-recovery

# 5. Interactive failover recovery (choose decrypt or reset-password)
privvault recover /mnt/usb/protected.pvault
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `privvault encrypt <folder> [-o <output.pvault>] [--delete-source] [--recovery-out <file>]` | Prompts for password (with confirmation), generates a 256-bit failover recovery key, streams the folder into an encrypted `.pvault` file, verifies all authentication tags, and optionally deletes the source folder only after verification succeeds. |
| `privvault decrypt <vault.pvault> [-o <output_dir>] [--use-recovery] [--force]` | Authenticates the header and all payload chunks, then safely extracts files to `<output_dir>`. |
| `privvault recover <vault.pvault> [--action decrypt\|reset-password] [-o <output_dir>]` | Interactive failover recovery using the recovery key: either decrypt the vault or set a new password (`reset-password`). |
| `privvault passwd <vault.pvault> [--use-recovery]` | Changes the vault password by rewrapping the DEK in Key Slot 1 without re-encrypting the payload. |
| `privvault verify <vault.pvault> [--use-recovery]` | Verifies the header MAC and every chunk's AES-256-GCM authentication tag in memory without writing any plaintext to disk. |

For non-interactive automation, passwords and recovery keys can also be supplied via `PRIVVAULT_PASSWORD`, `PRIVVAULT_NEW_PASSWORD`, and `PRIVVAULT_RECOVERY_KEY` environment variables (or `--password` / `--recovery-key` flags).

---

## Cryptographic Design

### 1. Envelope Encryption
- Every vault generates a fresh cryptographically random **256-bit Data Encryption Key (DEK)** via `os.urandom(32)`.
- **Key Slot 1 (Password)**:
  - User password is stretched with **Argon2id** (`64 MiB` memory, `3` iterations, `4` lanes, `16-byte` random salt) to derive a 256-bit Key Encryption Key (KEK).
  - The KEK wraps the DEK with **AES-256-GCM** (random 96-bit nonce), with Additional Authenticated Data (AAD) binding the slot type, KDF parameters, and immutable payload header hash.
- **Key Slot 2 (Failover Recovery Key)**:
  - A cryptographically random **256-bit Recovery Key** is generated and encoded as 14 hyphen-separated Base32 groups (`XXXX-XXXX-...-XXXX`): 13 groups (52 Base32 chars) for the 256-bit key + 1 group (4 Base32 chars) for a 20-bit SHA-256 typo-detection checksum.
  - Derived via **HKDF-SHA256** (16-byte random salt, domain-separated `info`) into a 256-bit KEK that wraps the same DEK with **AES-256-GCM**.
- **Full-Header Integrity (`HEADER_MAC`)**:
  - An `HMAC-SHA256(DEK, magic || version || header_len || header_json)` authenticates the entire header, including both key slots.
  - Changing the password (`passwd` / `recover`) only rewraps Slot 1 and recomputes `HEADER_MAC` using the existing DEK—no payload re-encryption is required.

### 2. Streaming Authenticated Payload
- The source folder is streamed into a POSIX-relative `tar` archive and encrypted on the fly in **64 KiB chunks** using **AES-256-GCM** (constant memory overhead, no unencrypted tar written to disk).
- **Per-Chunk Nonce**: `base_nonce (12 random bytes) XOR (0x00000000 || chunk_index_be64)`.
- **Per-Chunk AAD**: `b"privvault:v1:chunk" || SHA256(immutable_payload_header) || chunk_index_be64 || flags_u8 || plaintext_len_be32`.
  - Prevents chunk tampering, reordering, swapping, duplication, and truncation (final chunk must carry `flags = 0x01`, and trailing bytes after the final chunk are rejected).
- **Safe Extraction**:
  - Decryption verifies the entire chunk stream *before* extracting any files.
  - Every tar entry is validated to reject `..` path traversal, absolute POSIX/Windows paths, drive letters/UNC paths, special devices/FIFOs, and symlinks/hardlinks escaping the destination directory.

---

## Storing Your Failover Recovery Key Safely

Your failover recovery key has full authority to decrypt the vault or reset its password:

1. **Never store the recovery sheet next to the `.pvault` file** (e.g., do not leave `recovery.txt` on the same USB drive as `protected.pvault`).
2. **Preferred storage**:
   - Store the key in a dedicated, encrypted **password manager** (e.g., KeePassXC, Bitwarden, 1Password), **and/or**
   - Print the recovery sheet (`--recovery-out`) and store the paper copy in a locked physical safe or secure document folder, then delete the temporary `.txt` file.
3. **Test recovery once**: After creating a vault, run `privvault verify <vault.pvault> --use-recovery` to confirm you recorded the recovery key accurately.

---

## Development & Testing

```bash
uv sync
uv run pytest -v
```
