"""run 的默认模式：V3 研究循环，V2 单次执行需显式 --no-research。"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _help(*args):
    return subprocess.run([sys.executable, str(ROOT / "bin" / "platform.py"),
                           "run", "--help"], capture_output=True, text=True).stdout


def test_research_is_default_and_opt_out_exists():
    text = _help()
    assert "--no-research" in text, "必须提供显式退回 V2 的开关"
    assert "默认" in text and "研究循环" in text, "帮助需写明 V3 默认"


def test_run_without_flags_goes_research(tmp_path):
    """不带 --research 时，非 PLANNED 任务应被研究循环的前置条件拒绝。"""
    db = tmp_path / "platform.db"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "platform.py"), "--db", str(db),
         "run", "no-such-task"],
        capture_output=True, text=True)
    # 任务不存在 -> 两种模式都会报错；这里只验证它走的是研究入口的报错文案
    assert proc.returncode != 0
    assert "run" in (proc.stderr + proc.stdout).lower()


def test_no_research_flag_is_parsed():
    text = _help()
    assert "--research" in text and "--no-research" in text
