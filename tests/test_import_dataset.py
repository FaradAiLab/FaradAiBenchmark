"""Tests for runtime idempotent dataset importer in FaradAiBenchmark."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.import_dataset import (
    ReleaseConflictError,
    ReleaseVerificationError,
    file_sha256,
    import_dataset,
)


def _make_release(root: Path, version: str, payload: str) -> Path:
    rel = root / "mcp-traffic" / version
    rel.mkdir(parents=True, exist_ok=True)
    f = rel / "quick200.jsonl"
    f.write_text(payload, encoding="utf-8")
    manifest = {
        "schema_version": "1.0",
        "family": "mcp-traffic",
        "version": version,
        "export_tier": "internal-eval",
        "license_summary": {"MIT": 1},
        "created_at": "2026-12-22T00:00:00Z",
        "source_pins_sha256": "a" * 64,
        "files": [
            {
                "path": "quick200.jsonl",
                "sha256": file_sha256(f),
                "bytes": f.stat().st_size,
                "role": "quick",
                "record_count": 1,
            }
        ],
    }
    (rel / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return rel


def test_import_idempotent_coexistence_and_conflict(tmp_path: Path) -> None:
    src_v22 = _make_release(tmp_path / "dist", "v2.2.0", '{"id":"1"}\n')
    src_v23 = _make_release(tmp_path / "dist", "v2.3.0", '{"id":"2"}\n')
    dest = tmp_path / "datasets"

    r1 = import_dataset(src_v22, dest)
    assert r1.status == "imported"
    r2 = import_dataset(src_v22, dest)
    assert r2.status == "skipped"
    r3 = import_dataset(src_v23, dest)
    assert r3.status == "imported"

    reg = json.loads((dest / "registry.json").read_text(encoding="utf-8"))
    assert "mcp-traffic/v2.2.0" in reg["releases"]
    assert "mcp-traffic/v2.3.0" in reg["releases"]

    conflict = _make_release(tmp_path / "alt", "v2.3.0", '{"id":"conflict"}\n')
    with pytest.raises(ReleaseConflictError, match="different manifest SHA-256"):
        import_dataset(conflict, dest)


def test_import_rejects_corrupted_source_without_partial_dir(tmp_path: Path) -> None:
    src = _make_release(tmp_path / "dist", "v2.3.0", '{"id":"1"}\n')
    (src / "quick200.jsonl").write_text("tampered", encoding="utf-8")
    dest = tmp_path / "datasets"
    with pytest.raises(ReleaseVerificationError):
        import_dataset(src, dest)
    assert not (dest / "mcp-traffic" / "v2.3.0").exists()
