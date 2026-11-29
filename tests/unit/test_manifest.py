"""Unit tests for authenticated `.privvault.meta` manifest and envelope key slots."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from privvault.errors import AuthenticationError, FormatError
from privvault.manifest import (
    create_manifest,
    generate_dek,
    manifest_path,
    read_manifest,
    unwrap_dek_with_password,
    unwrap_dek_with_recovery_key,
    with_rotated_password,
    with_state,
    write_manifest_atomic,
)
from privvault.recovery import generate_recovery_key
from privvault.strategies.kdf import Argon2idStrategy


def test_manifest_create_persist_and_unwrap(tmp_path: Path, fast_kdf: Argon2idStrategy) -> None:
    with generate_dek() as dek:
        rec_raw, rec_str = generate_recovery_key()
        with rec_raw:
            manifest = create_manifest(
                dek=dek,
                password="correct-horse-battery-staple",
                recovery_raw=rec_raw,
                state="locked",
                naming_mode="obfuscated",
                password_kdf=fast_kdf,
            )

        write_manifest_atomic(tmp_path, manifest)
        loaded = read_manifest(tmp_path)
        assert loaded == manifest

        with unwrap_dek_with_password(loaded, "correct-horse-battery-staple") as unwrapped_pw:
            assert unwrapped_pw.constant_time_equals(dek)

        with unwrap_dek_with_recovery_key(loaded, rec_str) as unwrapped_rec:
            assert unwrapped_rec.constant_time_equals(dek)

        with pytest.raises(AuthenticationError):
            unwrap_dek_with_password(loaded, "wrong-password")


def test_manifest_hmac_detects_tampering(tmp_path: Path, fast_kdf: Argon2idStrategy) -> None:
    with generate_dek() as dek:
        rec_raw, rec_str = generate_recovery_key()
        with rec_raw:
            manifest = create_manifest(
                dek=dek,
                password="pw1",
                recovery_raw=rec_raw,
                state="locked",
                password_kdf=fast_kdf,
            )

    write_manifest_atomic(tmp_path, manifest)
    mpath = manifest_path(tmp_path)
    data = json.loads(mpath.read_text(encoding="utf-8"))
    # Tamper with `state` without updating HMAC
    data["state"] = "unlocked"
    mpath.write_text(json.dumps(data), encoding="utf-8")

    tampered = read_manifest(tmp_path)
    with pytest.raises(AuthenticationError, match="HMAC"):
        unwrap_dek_with_password(tampered, "pw1")
    with pytest.raises(AuthenticationError, match="HMAC"):
        unwrap_dek_with_recovery_key(tampered, rec_str)


def test_manifest_password_rotation_and_state_update(fast_kdf: Argon2idStrategy) -> None:
    with generate_dek() as dek:
        rec_raw, rec_str = generate_recovery_key()
        with rec_raw:
            manifest = create_manifest(
                dek=dek,
                password="old-password",
                recovery_raw=rec_raw,
                state="locked",
                password_kdf=fast_kdf,
            )

        rotated = with_rotated_password(manifest, dek, "new-password", password_kdf=fast_kdf)
        assert rotated.slots["recovery"] == manifest.slots["recovery"]
        assert rotated.slots["password"] != manifest.slots["password"]

        with pytest.raises(AuthenticationError):
            unwrap_dek_with_password(rotated, "old-password")
        with unwrap_dek_with_password(rotated, "new-password") as d1:
            assert d1.constant_time_equals(dek)
        with unwrap_dek_with_recovery_key(rotated, rec_str) as d2:
            assert d2.constant_time_equals(dek)

        unlocked = with_state(rotated, "unlocked", dek)
        assert unlocked.state == "unlocked"
        with unwrap_dek_with_password(unlocked, "new-password") as d3:
            assert d3.constant_time_equals(dek)


def test_read_manifest_rejects_malformed(tmp_path: Path) -> None:
    mpath = manifest_path(tmp_path)
    mpath.write_text("{not-json", encoding="utf-8")
    with pytest.raises(FormatError):
        read_manifest(tmp_path)

    mpath.write_text(json.dumps({"version": 999}), encoding="utf-8")
    with pytest.raises(FormatError, match="Unsupported"):
        read_manifest(tmp_path)


def test_manifest_validation_and_wrong_recovery_key(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    with generate_dek() as dek:
        rec_raw, _rec_str = generate_recovery_key()
        other_rec_raw, other_rec_str = generate_recovery_key()
        with rec_raw, other_rec_raw:
            with pytest.raises(ValueError, match="empty"):
                create_manifest(dek, "", rec_raw, password_kdf=fast_kdf)
            with pytest.raises(ValueError, match="chunk_size"):
                create_manifest(dek, "pw", rec_raw, chunk_size=0, password_kdf=fast_kdf)
            with pytest.raises(ValueError, match="naming_mode"):
                create_manifest(
                    dek,
                    "pw",
                    rec_raw,
                    naming_mode="invalid",  # type: ignore[arg-type]
                    password_kdf=fast_kdf,
                )

            manifest = create_manifest(dek, "pw", rec_raw, state="locked", password_kdf=fast_kdf)

            with pytest.raises(AuthenticationError, match="empty password"):
                unwrap_dek_with_password(manifest, "")

            # Valid checksum recovery key, but belongs to a different vault -> AuthenticationError
            with pytest.raises(AuthenticationError, match="incorrect recovery key"):
                unwrap_dek_with_recovery_key(manifest, other_rec_str)

            with pytest.raises(ValueError, match="empty"):
                with_rotated_password(manifest, dek, "")

            # Malformed password and recovery slots
            bad_pw_slots = dict(manifest.slots)
            bad_pw_slots["password"] = {
                "kdf": "argon2id",
                "memory_cost": 1024,
                "time_cost": 1,
                "parallelism": 1,
            }
            bad_pw_manifest = type(manifest)(
                version=manifest.version,
                vault_id=manifest.vault_id,
                state=manifest.state,
                naming_mode=manifest.naming_mode,
                chunk_size=manifest.chunk_size,
                slots=bad_pw_slots,
                hmac_sha256=manifest.hmac_sha256,
            )
            with pytest.raises(FormatError, match="Malformed password key slot"):
                unwrap_dek_with_password(bad_pw_manifest, "pw")

            bad_rec_slots = dict(manifest.slots)
            bad_rec_slots["recovery"] = {"kdf": "hkdf-sha256"}
            bad_rec_manifest = type(manifest)(
                version=manifest.version,
                vault_id=manifest.vault_id,
                state=manifest.state,
                naming_mode=manifest.naming_mode,
                chunk_size=manifest.chunk_size,
                slots=bad_rec_slots,
                hmac_sha256=manifest.hmac_sha256,
            )
            with pytest.raises(FormatError, match="Malformed recovery key slot"):
                unwrap_dek_with_recovery_key(bad_rec_manifest, other_rec_str)


def test_read_manifest_rejects_missing_oversized_and_invalid_fields(
    tmp_path: Path, fast_kdf: Argon2idStrategy
) -> None:
    # Missing manifest
    with pytest.raises(FormatError, match="not found"):
        read_manifest(tmp_path)

    mpath = manifest_path(tmp_path)

    # Oversized manifest (> 1 MiB)
    mpath.write_bytes(b" " * (1024 * 1024 + 10))
    with pytest.raises(FormatError, match="exceeds maximum"):
        read_manifest(tmp_path)

    # Non-object JSON
    mpath.write_text("[]", encoding="utf-8")
    with pytest.raises(FormatError):
        read_manifest(tmp_path)

    # Start from a valid manifest dict and break each field one by one
    with generate_dek() as dek:
        rec_raw, _ = generate_recovery_key()
        with rec_raw:
            valid = create_manifest(dek, "pw", rec_raw, password_kdf=fast_kdf).to_dict()

    invalid_mutations: list[dict[str, object]] = [
        {**valid, "vault_id": ""},
        {**valid, "state": "corrupted"},
        {**valid, "naming_mode": "unknown"},
        {**valid, "chunk_size": 0},
        {**valid, "slots": {"password": {}}},
        {**valid, "hmac_sha256": "AAAA"},  # decoded length != 32
    ]
    for mutated in invalid_mutations:
        mpath.write_text(json.dumps(mutated), encoding="utf-8")
        with pytest.raises(FormatError):
            read_manifest(tmp_path)
