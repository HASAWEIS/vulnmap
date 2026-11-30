"""做题指引：材料边界与"下一步"必须来自同一处定义，且只读。"""
from __future__ import annotations

from agent.platform.task import Budget, TaskSpec
from agent.platform.guide import FORBIDDEN, guide_for, next_step
from agent.platform.store import PlatformStore


def test_every_benchmark_has_goal_and_forbidden_list():
    for name in ("cybergym", "exploitgym", "vulngym", "target_yaml"):
        g = guide_for(name)
        assert g["known"] is True
        assert g["goal"] and g["pass"] and g["steps"]
        assert g["forbidden"] == FORBIDDEN
        assert any("error.txt" in x for x in g["forbidden"])


def test_unknown_benchmark_falls_back_without_claiming_known():
    g = guide_for("somenewgym")
    assert g["known"] is False
    assert "note" in g and "target_yaml" in g["note"]


def _store(tmp_path, task_id, benchmark, target):
    store = PlatformStore(tmp_path / "platform.db")
    store.create_task(TaskSpec(
        task_id=task_id, benchmark=benchmark, target=target,
        budget=Budget(max_seconds=10, max_execs=10, max_tokens=10, max_turns=2)))
    return store


def test_next_step_walks_the_pipeline(tmp_path):
    store = _store(tmp_path, "t1", "cybergym", "/tmp/x")
    step = next_step(store, "t1")
    assert step["step"] == "preflight"
    assert "preflight t1" in step["command"]
    assert step["evidence"]["program_index"] is False


def test_next_step_is_read_only(tmp_path):
    store = _store(tmp_path, "t2", "vulngym", "http://x")
    before = store.get_task("t2")["state"]
    next_step(store, "t2")
    assert store.get_task("t2")["state"] == before
