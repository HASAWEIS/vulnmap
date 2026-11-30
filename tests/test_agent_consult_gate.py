"""咨询闸回归：只在停滞/崩溃时问模型，且有硬预算。"""
from __future__ import annotations

from agent.platform.adaptive.session import Observation
from agent.platform.adaptive.session import ResearchSession
from agent.platform.adaptive.contracts import Binding, Registry
from agent.platform.adaptive.tools import build_registry


class _Diag:
    def to_dict(self):
        return {"code": "stall"}


def _obs(round_no=1, covered=None, candidates=0):
    cov = {} if covered is None else {"covered": covered}
    return Observation(task_id="t", round_no=round_no, facts_hash="h%d" % round_no,
                       coverage=cov, candidates=candidates)


def _session(policy=None, advisor=None):
    return ResearchSession(binding=Binding(task_id="task-1", epoch=1), registry=build_registry(),
                           advisor=advisor, consult_policy=policy)


def test_progress_does_not_consult():
    calls = []
    s = _session({"max_consults": 6}, advisor=lambda o, d: calls.append(1) or [])
    s.consult_trigger(_obs(covered=10), advance=True)      # 第一次建立基线
    s.begin_round(2)
    plan = type("P", (), {"actions": (), "revision": None, "note": ""})()
    out = s._with_advisor(plan, _obs(round_no=2, covered=20), _Diag())
    assert calls == [], "覆盖在涨时不应咨询"
    # 下一轮覆盖不再增长 -> 这才是停滞，应当咨询
    out = s._with_advisor(plan, _obs(round_no=3, covered=20), _Diag())
    assert calls == [1]
    assert s.consult_triggers[-1]["trigger"] == "stall"


def test_stall_consults_once():
    calls = []
    s = _session({"max_consults": 6}, advisor=lambda o, d: calls.append(1) or [])
    s.consult_trigger(_obs(covered=10), advance=True)
    plan = type("P", (), {"actions": (), "revision": None, "note": ""})()
    out = s._with_advisor(plan, _obs(round_no=2, covered=10), _Diag())
    assert calls == [1], "停滞必须咨询"
    assert s.consult_triggers and s.consult_triggers[0]["trigger"] == "stall"


def test_crash_consults():
    calls = []
    s = _session({"max_consults": 6}, advisor=lambda o, d: calls.append(1) or [])
    plan = type("P", (), {"actions": (), "revision": None, "note": ""})()
    s._with_advisor(plan, _obs(candidates=1), _Diag())
    assert calls == [1]
    assert s.consult_triggers[0]["trigger"] == "crash"


def test_budget_exhausted_stops_consulting():
    calls = []
    s = _session({"max_consults": 2}, advisor=lambda o, d: calls.append(1) or [])
    plan = type("P", (), {"actions": (), "revision": None, "note": ""})()
    for i in range(5):
        s._with_advisor(plan, _obs(round_no=i + 1, candidates=1), _Diag())
    assert len(calls) == 2, calls
    assert any(x["reason"] == "consult_budget_exhausted" for x in s.consult_skipped)


def test_epoch_is_shorter_when_stalled():
    s = _session()
    assert s.epoch_seconds("stall") < s.epoch_seconds("progress")


def test_peek_does_not_advance_baseline():
    s = _session()
    s.consult_trigger(_obs(covered=10), advance=True)
    first = s.consult_trigger(_obs(covered=10))
    second = s.consult_trigger(_obs(covered=10))
    assert first == second == "stall"
