"""Tests for versioned dataset discovery and Parity Guard version/hash checks."""

from __future__ import annotations

from adapters.report_registry import _compute_parity_warnings, _resolve_dataset_version_and_hash
from web.app import get_available_datasets


def test_parity_guard_detects_version_and_hash_mismatch() -> None:
    runs = [
        {
            "run_id": "r1",
            "status": "completed",
            "dataset_base": "farad_decision_bench",
            "dataset_version": "v2.2.0",
            "manifest_sha256": "a" * 64,
            "tier_scope": "all",
            "enable_l1": True,
            "total_cases": 2000,
            "runtime_tier": "LOCAL",
            "model_name": "test-model",
        },
        {
            "run_id": "r2",
            "status": "completed",
            "dataset_base": "farad_decision_bench",
            "dataset_version": "v2.3.0",
            "manifest_sha256": "b" * 64,
            "tier_scope": "all",
            "enable_l1": True,
            "total_cases": 2000,
            "runtime_tier": "LOCAL",
            "model_name": "test-model",
        },
    ]
    warnings = _compute_parity_warnings(runs)
    assert any("Dataset version mismatch" in w for w in warnings)
    assert any("manifest SHA-256 mismatch" in w for w in warnings)


def test_resolve_dataset_version_from_imported_path() -> None:
    ver, digest = _resolve_dataset_version_and_hash(
        "/tmp/data/datasets/mcp-traffic/v2.3.0/farad_decision_bench.parquet"
    )
    assert ver == "v2.3.0"
    assert digest is None


def test_web_app_discovers_imported_v23_dataset() -> None:
    datasets = get_available_datasets(include_legacy=True)
    imported_ids = [d["id"] for d in datasets if d.get("source") == "FaradAiDatasets"]
    assert any(i.startswith("mcp-traffic/v2.3.0/") for i in imported_ids)
