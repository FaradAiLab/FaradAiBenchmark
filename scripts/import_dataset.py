#!/usr/bin/env python3
"""Runtime idempotent dataset importer implementing the FaradAiDatasets release contract."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

DEFAULT_DEST_ROOT = Path(__file__).resolve().parent.parent / "data" / "datasets"


class ReleaseVerificationError(Exception):
    """Raised when a release manifest or file checksum fails validation."""


class ReleaseConflictError(Exception):
    """Raised when an existing `(family, version)` conflicts with incoming manifest SHA-256."""


class ReleaseFile(BaseModel):
    path: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    bytes: int = Field(ge=0)
    role: str = Field(min_length=1)
    record_count: int | None = Field(default=None, ge=0)


class ReleaseManifest(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    family: str = Field(min_length=1)
    version: str = Field(pattern=r"^v\d+\.\d+\.\d+$")
    export_tier: Literal["internal-eval", "simulator-safe"]
    license_summary: dict[str, int]
    created_at: str
    source_pins_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    files: list[ReleaseFile] = Field(min_length=1)
    metadata: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True)
class ImportResult:
    status: Literal["imported", "skipped"]
    family: str
    version: str
    dest_dir: Path
    manifest_sha256: str


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_release(release_dir: Path) -> ReleaseManifest:
    manifest_path = release_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ReleaseVerificationError(f"Missing manifest.json in {release_dir}")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest = ReleaseManifest.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise ReleaseVerificationError(f"Invalid manifest.json in {release_dir}: {exc}") from exc

    root_resolved = release_dir.resolve()
    for entry in manifest.files:
        rel_path = Path(entry.path)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            raise ReleaseVerificationError(f"Unsafe release file path: {entry.path!r}")
        target = (release_dir / rel_path).resolve()
        if not target.is_relative_to(root_resolved):
            raise ReleaseVerificationError(f"Release file escapes directory: {entry.path!r}")
        if not target.is_file():
            raise ReleaseVerificationError(f"Missing release file: {entry.path}")
        if target.stat().st_size != entry.bytes:
            raise ReleaseVerificationError(f"Size mismatch for {entry.path}")
        if file_sha256(target) != entry.sha256:
            raise ReleaseVerificationError(f"SHA-256 mismatch for {entry.path}")
    return manifest


def _load_registry(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema_version": "1.0", "releases": {}}
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("schema_version", "1.0")
    data.setdefault("releases", {})
    return data


def _save_registry_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_name(f".registry-{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def import_dataset(src_dir: Path, dest_root: Path = DEFAULT_DEST_ROOT) -> ImportResult:
    """Idempotently verify and import a versioned FaradAiDatasets release directory."""
    manifest = verify_release(src_dir)
    manifest_hash = file_sha256(src_dir / "manifest.json")
    key = f"{manifest.family}/{manifest.version}"

    dest_root.mkdir(parents=True, exist_ok=True)
    registry_path = dest_root / "registry.json"
    registry = _load_registry(registry_path)
    releases: dict[str, Any] = registry["releases"]
    family_dir = dest_root / manifest.family
    target_dir = family_dir / manifest.version

    existing = releases.get(key)
    if existing is not None:
        existing_hash = str(existing.get("manifest_sha256", ""))
        if existing_hash == manifest_hash and target_dir.is_dir():
            return ImportResult("skipped", manifest.family, manifest.version, target_dir, manifest_hash)
        raise ReleaseConflictError(
            f"Release {key} already exists with different manifest SHA-256 "
            f"(existing={existing_hash}, incoming={manifest_hash})"
        )

    if target_dir.exists():
        existing_manifest = target_dir / "manifest.json"
        if existing_manifest.is_file() and file_sha256(existing_manifest) == manifest_hash:
            releases[key] = {
                "family": manifest.family,
                "version": manifest.version,
                "export_tier": manifest.export_tier,
                "manifest_sha256": manifest_hash,
                "imported_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            }
            _save_registry_atomic(registry_path, registry)
            return ImportResult("skipped", manifest.family, manifest.version, target_dir, manifest_hash)
        raise ReleaseConflictError(f"Destination {target_dir} already exists with conflicting data")

    family_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = family_dir / f".tmp-{manifest.version}-{uuid.uuid4().hex[:8]}"
    staging_dir.mkdir(parents=True, exist_ok=False)
    try:
        shutil.copy2(src_dir / "manifest.json", staging_dir / "manifest.json")
        for entry in manifest.files:
            dst = staging_dir / entry.path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_dir / entry.path, dst)
        verify_release(staging_dir)
        staging_dir.rename(target_dir)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    releases[key] = {
        "family": manifest.family,
        "version": manifest.version,
        "export_tier": manifest.export_tier,
        "manifest_sha256": manifest_hash,
        "imported_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    _save_registry_atomic(registry_path, registry)
    return ImportResult("imported", manifest.family, manifest.version, target_dir, manifest_hash)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import a versioned FaradAiDatasets release.")
    parser.add_argument("--src", type=Path, required=True, help="Path to dist/<family>/<version>/")
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST_ROOT, help="Target datasets root.")
    args = parser.parse_args(argv)
    try:
        result = import_dataset(args.src, args.dest)
        if result.status == "skipped":
            print(f"SKIPPED (already imported): {result.family}/{result.version} ({result.manifest_sha256[:12]})")
        else:
            print(f"IMPORTED: {result.family}/{result.version} -> {result.dest_dir} ({result.manifest_sha256[:12]})")
        return 0
    except (ReleaseVerificationError, ReleaseConflictError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
