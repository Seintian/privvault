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
- **File permissions and timestamps**: Decrypted files restore authenticated `mtime` and safe POSIX mode bits (`0o777`, with setuid/setgid/sticky bits stripped for safety). Extended attributes (xattrs), Windows ACLs, macOS resource forks, and hard links are not preserved.
- **Copy-on-Write (CoW) filesystems & SSD wear leveling**: On Linux Btrfs, `privvault` attempts best-effort `FS_NOCOW_FL` on new temp files, and `--shred` performs a NIST SP 800-88 single zero pass + `fsync` before unlinking plaintext originals. However, neither user-space zeroing nor `FS_NOCOW_FL` can guarantee physical erasure on SSDs (FTL wear leveling) or CoW snapshots (Btrfs/ZFS/APFS); use Full Disk Encryption (LUKS/FileVault/BitLocker) for physical-media confidentiality.
- **Python memory zeroization limits**: `SecretBytes` explicitly overwrites its internal `bytearray` on exit, but CPython's immutable `bytes` objects passed into C crypto libraries and garbage-collected strings (such as CLI passwords) cannot be deterministically scrubbed from process memory.
- **CLI flag exposure**: Passing `--password`, `--new-password`, or `--recovery-key` on the command line may expose secrets in process listings (`ps`) and shell history. Prefer interactive prompts, `--password-stdin` / `--new-password-stdin` / `--recovery-key-stdin`, or environment variables on shared systems.

## Supply-Chain & Release Verification

- All GitHub Actions workflows enforce full 40-character commit SHA pinning (enforced server-side via repository Actions permissions), and CI verifies `uv` binary checksums (`require-checksums: true`) plus SHA-256 package hashes from `uv.lock`.
- Tagged releases (`v*.*.*`) publish `SHA256SUMS.txt` alongside GitHub Artifact Build Provenance attestations (`actions/attest-build-provenance`), which can be verified with:
  ```bash
  sha256sum -c SHA256SUMS.txt
  gh attestation verify privvault-*.whl --repo Seintian/privvault
  ```
