# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `privvault` (such as a cryptographic flaw, authentication bypass, path traversal, or secret leakage), **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories (or contact the repository maintainers directly) with:
- A clear description of the vulnerability and its impact
- Minimal reproduction steps or proof-of-concept
- Affected version(s) and OS / Python version

## Threat Model & Known Limitations

`privvault` is designed to protect **file contents and filenames at rest** against offline attackers who obtain a copy of an encrypted vault folder (e.g., stolen laptop, lost USB drive, compromised cloud backup).

### What `privvault` Protects Against
- **Offline brute-force / rainbow-table attacks** via Argon2id (64 MiB, 3 iterations, 4 lanes, per-vault random salt) and bounded KDF parameters to prevent memory/CPU DoS from tampered manifests.
- **Tampering, truncation, chunk reordering, and intra-vault relocation** via per-file HKDF-SHA256 subkeys, AES-256-GCM AEAD chunks with header/index/final-flag AAD, strict relative-directory binding, and full-manifest HMAC-SHA256.
- **Partial-write corruption on power loss or media disconnect** via atomic temp files (`0o600`), `fsync`, atomic `os.replace`, and parent-directory `fsync`.
- **Path traversal, symlink escapes, and silent overwrites** via strict path validation, refusal to follow external symlinks, and explicit collision errors.

### What `privvault` Does NOT Protect Against (Non-Goals)
- **Compromised live host**: If an attacker has root/malware access on your machine while you unlock the vault, they can read plaintext files, keystrokes, or process memory.
- **Directory structure, file counts, and approximate file sizes**: `privvault` encrypts files in-place inside the existing directory hierarchy. Directory names, nesting depth, file counts, and approximate per-file sizes remain observable on disk.
- **File permissions and timestamps**: Decrypted files are created via `0o600` temp files and replaced atomically; original POSIX mode bits (e.g., executable `+x`) and `mtime` are not preserved.
- **Python memory zeroization limits**: `SecretBytes` explicitly overwrites its internal `bytearray` on exit, but CPython's immutable `bytes` objects passed into C crypto libraries and garbage-collected strings (such as CLI passwords) cannot be deterministically scrubbed from process memory.
- **CLI flag exposure**: Passing `--password` or `--recovery-key` on the command line may expose secrets in process listings (`ps`) and shell history. Prefer interactive prompts, `--password-stdin` / `--recovery-key-stdin`, or environment variables on shared systems.
