"""静态调用点 → 可触发种子：守卫挖掘、最小修复、计划生成。

原则：约束只从源码读；读不到源码必须记 missing_source，不许猜。
"""
from __future__ import annotations

import json

from agent.discovery.reach import (Constraint, build_plan, mine_guards,
                                   plan_from_outdir, repair_seed, satisfies)

SRC = '''int parse(const uint8_t *p, size_t n) {
    if (n < 8) return -1;
    if (n > 64) return -1;
    if (n % 4 != 0) return -1;
    if (memcmp(p, "RIFF", 4)) return -1;
    memcpy(dst, p + 8, n);      /* sink */
    return 0;
}
'''


def _kinds(cs):
    return {c.kind: c.value for c in cs}


def test_mines_length_align_magic_guards():
    cs = mine_guards(SRC, site_line=6)
    got = _kinds(cs)
    assert got.get("min_len") == 8
    assert got.get("max_len") == 64
    assert got.get("magic") == "RIFF"


def test_no_guard_means_no_constraint():
    cs = mine_guards("int f(const char *p){ memcpy(d, p, 4); }", site_line=1)
    assert cs == []


def test_repair_prepends_magic_pads_and_satisfies():
    cs = [Constraint("min_len", 8, 1, "if (n < 8)"),
          Constraint("align", 4, 1, "% 4 == 0"),
          Constraint("magic", "RIFF", 1, 'memcmp(p, "RIFF", 4)')]
    fixed, actions = repair_seed(b"A", cs)
    assert fixed.startswith(b"RIFF")
    assert len(fixed) >= 8 and len(fixed) % 4 == 0
    assert satisfies(fixed, cs)
    assert {a["kind"] for a in actions} >= {"prepend_magic", "pad"}


def test_truncate_when_over_max():
    cs = [Constraint("max_len", 16, 1, "if (n > 16)")]
    fixed, actions = repair_seed(b"x" * 100, cs)
    assert len(fixed) == 16
    assert any(a["kind"] == "truncate" for a in actions)


def test_build_plan_skips_when_source_missing():
    class Idx:
        call_sites = [{"file": "nope.c", "line": 10, "id": "x"}]

    plans = build_plan(Idx(), [{"data": b"abc"}], source_loader=lambda p: "")
    assert plans[0]["missing_source"] is True
    assert plans[0]["constraints"] == []


def test_build_plan_records_repaired_seed():
    class Idx:
        call_sites = [{"file": "a.c", "line": 6, "id": "y"}]

    plans = build_plan(Idx(), [{"data": b"\\x00" * 4, "source": "corpus/x"}],
                       source_loader=lambda p: SRC)
    seeds = plans[0]["seeds"]
    assert seeds and seeds[0]["repaired"] is True
    assert seeds[0]["predicted"] == "repaired"


def test_plan_from_outdir_writes_artifact(tmp_path):
    out = tmp_path / "out"
    (out / "corpus").mkdir(parents=True)
    (out / "corpus" / "s1").write_bytes(b"\\x00" * 4)
    (out / "callsites.json").write_text(json.dumps({
        "sites": [{"file": "a.c", "line": 6, "id": "y", "function": "parse"}]}),
        encoding="utf-8")
    target = tmp_path / "src"
    target.mkdir()
    (target / "a.c").write_text(SRC, encoding="utf-8")

    doc = plan_from_outdir(out, target, limit_sites=1)
    assert doc["sites_planned"] == 1 and doc["seeds_available"] == 1
    assert (out / "reach_plan.json").is_file()
    assert doc["plans"][0]["constraints"]


def test_plan_from_outdir_without_callsites(tmp_path):
    doc = plan_from_outdir(tmp_path, tmp_path)
    assert doc["error"] == "callsites_missing"
