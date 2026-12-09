"""Unit tests for the public top-level privvault API and version metadata."""

from __future__ import annotations

import tomllib
from pathlib import Path

import privvault


def test_public_all_exports_are_accessible() -> None:
    assert "RekeyResult" in privvault.__all__
    assert "restore_manifest_from_backup" in privvault.__all__
    for name in privvault.__all__:
        assert hasattr(privvault, name), f"Missing exported symbol: {name}"


def test_version_matches_pyproject() -> None:
    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    assert privvault.__version__ == data["project"]["version"]
