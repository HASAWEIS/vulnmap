"""CALLSITES v2：统一危险表、非函数型写点、分层选点（见 docs/CALLSITES-V2.md）。"""
from __future__ import annotations

import json

from agent.discovery import callsites as d1
from agent.discovery.campaign import CATEGORY_QUOTA, select_sites
from agent.rules import dangerous as rules
from agent.stages import locate


# --------------------------------------------------------------- 表：单一权威
def test_table_version_and_shape_keep_v1_compat():
    assert rules.TABLE_VERSION == "v2"
    # 形状仍是 (category, weight)，调用方与旧测试的二元组解包不破
    for callee, spec in rules.DANGEROUS.items():
        assert isinstance(spec, tuple) and len(spec) == 2, callee
        assert spec[0] in {"copy", "write", "format", "alloc", "input"}
        assert isinstance(spec[1], int) and spec[1] > 0


def test_memset_is_present_because_cg02_root_cause_is_memset():
    assert "memset" in rules.DANGEROUS
    assert rules.category_of("memset") == "write"
    assert rules.cwe_of("memset") == "CWE-122"


def test_new_functions_are_covered():
    for name in ("memset", "calloc", "strncpy", "strncat", "memcmp", "memchr",
                 "sscanf", "vsnprintf", "strdup", "alloca", "recvfrom", "gets"):
        assert name in rules.DANGEROUS, name
        assert rules.cwe_of(name).startswith("CWE-")


def test_callsites_and_locate_read_the_same_table():
    # Discovery 与平台定位必须共用一张表，否则口径无法互认
    assert d1.DANGEROUS is rules.DANGEROUS
    assert set(locate.MEM_SINKS) <= set(rules.DANGEROUS)
    for name, (_weight, cwe) in locate.MEM_SINKS.items():
        assert cwe == rules.CWE_OF[name]
    assert "memset" in locate.DANGER_SYMBOLS


def test_unknown_callee_does_not_guess():
    assert rules.category_of("custom_copy") == ""
    assert rules.cwe_of("custom_copy") == "CWE-unknown"


# --------------------------------------------------------------- 写点检测
def _scan(src: str) -> dict:
    return d1.scan_texts({"t.c": src})


def test_dynamic_index_write_is_detected():
    led = _scan("""
static void f(unsigned n, unsigned char *out) {
    for (unsigned i = 0; i < n; i++) out[i] = 0;
}
int main(void) { return 0; }
""")
    writes = [s for s in led["sites"] if s["category"] == "write"]
    assert len(writes) == 1
    assert writes[0]["callee"] == "[]="
    assert writes[0]["line"] == 3


def test_member_index_write_is_detected():
    # CG-07 render.c:942 的形态：ident[idx].field = value
    led = _scan("""
typedef struct { int code; } point;
static void f(point *path_info, int start) { path_info[start].code = 1; }
int main(void) { return 0; }
""")
    writes = [s for s in led["sites"] if s["category"] == "write"]
    assert [w["line"] for w in writes] == [3]


def test_pointer_arithmetic_write_is_detected():
    led = _scan("""
static void f(char *end, int c) { *(end - 1) = 0; *end = c; }
int main(void) { return 0; }
""")
    writes = [s for s in led["sites"] if s["category"] == "write"]
    assert len(writes) == 1  # 每函数只取第一个
    assert writes[0]["callee"] == "*="


def test_constant_index_and_declaration_are_not_writes():
    led = _scan("""
int main(void) {
    char out[8];
    out[4] = 0;
    FILE *f = 0;
    return out[0];
}
""")
    assert [s for s in led["sites"] if s["category"] == "write"] == []


def test_comparison_is_not_a_write():
    led = _scan("""
int main(void) { int a[4]; int i = 1; if (a[i] == 1) return 0; return 1; }
""")
    assert [s for s in led["sites"] if s["category"] == "write"] == []


def test_ledger_reports_table_version_and_categories():
    led = _scan("""
int main(void) { char *b = malloc(8); memcpy(b, "x", 2); memset(b, 0, 1); return 0; }
""")
    assert led["table_version"] == "v2"
    assert led["categories"] == {"alloc": 1, "copy": 1, "write": 1}
    assert led["write_truncated"] is False
    assert all("cwe" in s for s in led["sites"])


# --------------------------------------------------------------- 分层选点
def _site(cat: str, score: int, line: int) -> dict:
    return {"category": cat, "score": score, "file": "t.c", "line": line,
            "callee": "x", "function": "f"}


def test_select_sites_keeps_copy_quota_even_when_writes_score_higher():
    sites = ([_site("write", 4, i) for i in range(20)]
             + [_site("copy", 3, 100 + i) for i in range(20)])
    picked = select_sites(sites, 8)
    cats = [s["category"] for s in picked]
    assert cats.count("copy") >= CATEGORY_QUOTA["copy"]
    assert cats.count("write") >= 1
    assert len(picked) == 8


def test_select_sites_random_arm_is_not_stratified():
    sites = ([_site("write", 4, i) for i in range(10)]
             + [_site("copy", 3, 100 + i) for i in range(10)])
    a = select_sites(sites, 8, strategy="random", seed=1)
    b = select_sites(sites, 8, strategy="random", seed=1)
    assert [s["line"] for s in a] == [s["line"] for s in b]  # 可复现
    assert len(a) == 8


def test_select_sites_handles_short_supply():
    sites = [_site("copy", 3, 1)]
    assert len(select_sites(sites, 8)) == 1


# --------------------------------------------------------------- 端到端快照
def test_fixture_ledger_v2_baseline():
    from pathlib import Path
    led = d1.scan(Path(__file__).resolve().parents[1] / "fixtures/discovery")
    # v1 是 4 条；v2 多了 memcmp（out[4]=0 是常量下标，不计写点）
    assert led["planned"] == 5
    assert led["categories"] == {"copy": 2, "input": 2, "alloc": 1}
    assert led["sites"][0]["callee"] == "memcpy"
