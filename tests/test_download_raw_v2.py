"""Offline unit tests for Phase 10B bidirectional open-source dataset acquisition."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

from scripts import download_raw


def test_registry_includes_bidirectional_v2_sources():
    for key in (
        "mcp_benign_manifests",
        "mcptox_official",
        "mcptox_benchmark_json",
        "ai4privacy_pii",
        "xlam_benign_calls",
    ):
        assert key in download_raw.DATASET_REGISTRY


def test_download_hf_rows_dataset_paginates_and_skips_when_cached(tmp_path: Path):
    info = {
        "name": "Test HF Rows",
        "type": "hf_rows",
        "dataset": "test/ds",
        "config": "default",
        "split": "train",
        "max_rows": 150,
        "target_dir": "test_hf",
    }

    calls: list[dict] = []

    def fake_get(url: str, params: dict, timeout: int):
        calls.append(dict(params))
        offset = params["offset"]
        length = params["length"]
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        resp.json.return_value = {
            "rows": [{"row": {"id": offset + i, "text": f"sample-{offset + i}"}} for i in range(length)]
        }
        return resp

    ok = download_raw.download_hf_rows_dataset(
        "test_hf",
        info,
        force=False,
        raw_data_dir=tmp_path,
        http_get=fake_get,
    )
    assert ok is True
    assert len(calls) == 2
    assert calls[0]["offset"] == 0 and calls[0]["length"] == 100
    assert calls[1]["offset"] == 100 and calls[1]["length"] == 50

    out_file = tmp_path / "test_hf" / "samples.jsonl"
    lines = [json.loads(ln) for ln in out_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 150
    assert lines[0]["id"] == 0
    assert lines[-1]["id"] == 149

    # Cached run skips HTTP requests unless force=True
    calls.clear()
    ok_cached = download_raw.download_hf_rows_dataset(
        "test_hf",
        info,
        force=False,
        raw_data_dir=tmp_path,
        http_get=fake_get,
    )
    assert ok_cached is True
    assert calls == []


def test_download_hf_rows_falls_back_when_primary_gated_or_501(tmp_path: Path):
    info = {
        "name": "Gated Primary",
        "type": "hf_rows",
        "dataset": "gated/ds",
        "fallback_datasets": ["not_impl/ds", "open/ds"],
        "config": "default",
        "split": "train",
        "max_rows": 10,
        "target_dir": "gated_test",
    }

    seen_datasets: list[str] = []

    def fake_get(url: str, params: dict, timeout: int):
        seen_datasets.append(params["dataset"])
        resp = MagicMock()
        if params["dataset"] == "gated/ds":
            resp.status_code = 401
            return resp
        if params["dataset"] == "not_impl/ds":
            resp.status_code = 501
            return resp
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"rows": [{"row": {"ok": True}} for _ in range(params["length"])]}
        return resp

    ok = download_raw.download_hf_rows_dataset(
        "gated_test",
        info,
        force=True,
        raw_data_dir=tmp_path,
        http_get=fake_get,
    )
    assert ok is True
    assert seen_datasets == ["gated/ds", "not_impl/ds", "open/ds"]


def test_download_http_file_dataset_verifies_sha256(tmp_path: Path):
    import hashlib

    payload = b'{"servers": []}'
    sha = hashlib.sha256(payload).hexdigest()
    info = {
        "name": "Pinned JSON",
        "type": "http_file",
        "url": "https://example.com/response_all.json",
        "sha256": sha,
        "target_dir": "mcptox_official",
        "filename": "response_all.json",
    }
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.content = payload

    ok = download_raw.download_http_file_dataset(
        "mcptox_benchmark_json",
        info,
        force=False,
        raw_data_dir=tmp_path,
        http_get=lambda url, timeout: resp,
    )
    assert ok is True
    assert (tmp_path / "mcptox_official" / "response_all.json").read_bytes() == payload

    bad_info = {**info, "sha256": "0" * 64}
    ok_bad = download_raw.download_http_file_dataset(
        "mcptox_benchmark_json",
        bad_info,
        force=True,
        raw_data_dir=tmp_path,
        http_get=lambda url, timeout: resp,
    )
    assert ok_bad is False


def test_download_raw_list_cli_exits_zero():
    proc = subprocess.run(
        [sys.executable, "scripts/download_raw.py", "--list"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "ai4privacy_pii" in proc.stdout
    assert "mcp_benign_manifests" in proc.stdout
