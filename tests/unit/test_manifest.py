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
