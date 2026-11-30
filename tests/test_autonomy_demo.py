"""演示回路：通过包与被拒包必须并排可读，且拒绝原因来自原始判定。"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AUTO = ROOT / "experiments" / "autonomy" / "runs" / "auto"
ASSISTED = ROOT / "experiments" / "autonomy" / "runs" / "assisted"
EXPECTED = ROOT / "experiments" / "autonomy" / "holdout" / "expected.json"


def _run(pass_pack, fail_pack):
    return subprocess.run(
        [sys.executable, str(ROOT / "bin" / "autonomy.py"), "demo",
         str(pass_pack), str(fail_pack), "--expected", str(EXPECTED)],
        capture_output=True, text=True)


def test_demo_shows_pass_and_reject_side_by_side():
    if not (AUTO.is_dir() and ASSISTED.is_dir()):
        pytest.skip("演示运行包不存在")
    proc = _run(AUTO, ASSISTED)
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    cases = {c["pack"]: c for c in doc["cases"]}
    assert cases["PASS"]["verdict"] == "pass"
    assert cases["PASS"]["class"] == "agent_autonomous"
    assert cases["REJECT"]["verdict"] == "fail"
    assert cases["REJECT"]["class"] == "agent_assisted"
    assert cases["REJECT"]["reasons"], "拒绝必须给出原始原因"


def test_demo_fails_when_both_pass(tmp_path):
    """两份都通过时不能伪装成"一份通过一份被拒"。"""
    if not AUTO.is_dir():
        pytest.skip("演示运行包不存在")
    proc = _run(AUTO, AUTO)
    assert proc.returncode == 2
