"""只读健康检查：版本、统计来源、刷新时间必须可查且不写盘。"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

fastapi_testclient = pytest.importorskip("fastapi.testclient")

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def client():
    from vulnmap_platform.api.app import app
    return fastapi_testclient.TestClient(app)


def test_health_reports_version_source_and_refresh(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    d = r.json()
    assert d["ok"] is True and d["read_only"] is True
    assert d["version"], "必须给出版本（无 VERSION 文件时为 unversioned）"
    src = d["stats_source"]
    assert src["path"].endswith("LEDGER.json")
    assert src["present"] is True
    assert src["mtime"], "统计来源必须有 mtime，页面数字才能说明'什么时候的'"
    assert d["refreshed_at"]


def test_health_is_read_only(client, tmp_path):
    """健康检查不得改动统计来源文件。"""
    ledger = ROOT / "experiments" / "LEDGER.json"
    before = ledger.stat().st_mtime_ns
    digest_before = ledger.read_bytes()
    for _ in range(3):
        client.get("/api/health")
    assert ledger.stat().st_mtime_ns == before
    assert ledger.read_bytes() == digest_before
