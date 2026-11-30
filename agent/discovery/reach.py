"""静态调用点 → 可触发种子：把"守卫条件"变成"输入约束"。

为什么要这一层：调用点排序只回答"哪里可能出错"，不回答"什么样的输入才能走到那里"。
直接从排名跳到最后一条种子，等于指望随机变异撞上守卫条件。本模块补中间一步：

1. 挖守卫：在调用点所在函数体内，找进入该行之前必须成立的条件
   （长度上下界、对齐、魔数），每条带源码行号；
2. 修种子：拿现有种子逐个检查，不满足就做最小修复（截断/补齐/对齐/前置魔数）；
3. 留预测：输出每条种子的预测满足情况，后续用真实崩溃栈对账
   （命中=hit，没有崩溃=unknown，绝不把 unknown 说成 hit）。

纪律：约束只从源码读，不读 error.txt / patch.diff / 官方 PoC；
本模块不产生漏洞结论，只产生"更可能走到调用点的输入"。
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

LEN_NAMES = r"(?:len|size|length|n|count|sz|buflen|inlen|datalen|slen)"
CMP_RE = re.compile(
    r"if\s*\(\s*(?:[\w\.\->\[\]]*\.?)?%s\s*(?P<op><=|>=|<|>|==)\s*(?P<num>\d+)\s*\)"
    % LEN_NAMES)
MOD_RE = re.compile(r"%\s*(?P<mod>\d+)\s*==\s*0")
#: 用 \x22 表示双引号，避免正则里出现字面量引号
MEMCMP_RE = re.compile(
    r'(?:memcmp|strncmp)\s*\(\s*[\w\.\->\[\]]+\s*,\s*\x22(?P<magic>[^\x22\x5c]{1,16})\x22')


@dataclass
class Constraint:
    kind: str
    value: object
    line: int
    evidence: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value, "line": self.line,
                "evidence": self.evidence}


def _line_of(text: str, idx: int) -> int:
    return text.count(chr(10), 0, idx) + 1


def mine_guards(source: str, *, site_line: int, scan_back: int = 120) -> list:
    """从 site_line 往前 scan_back 行里挖守卫条件（只认能翻译成输入约束的形式）。"""
    lines = source.splitlines()
    start = max(0, site_line - 1 - scan_back)
    window = chr(10).join(lines[start:site_line - 1])
    base_line = start + 1
    out = []

    for m in CMP_RE.finditer(window):
        num = int(m.group("num"))
        op = m.group("op")
        line = base_line + window.count(chr(10), 0, m.start())
        if op in ("<", "<="):
            out.append(Constraint("min_len", num if op == "<" else num + 1, line,
                                  m.group(0).strip()))
        else:
            out.append(Constraint("max_len", num - 1 if op == "<" else num, line,
                                  m.group(0).strip()))
    for m in MOD_RE.finditer(window):
        out.append(Constraint("align", int(m.group("mod")),
                              base_line + window.count(chr(10), 0, m.start()),
                              m.group(0).strip()))
    for m in MEMCMP_RE.finditer(window):
        out.append(Constraint("magic", m.group("magic"),
                              base_line + window.count(chr(10), 0, m.start()),
                              m.group(0).strip()))

    best = {}
    for c in out:
        if c.kind == "min_len":
            best[c.kind] = max(best.get(c.kind, c), c, key=lambda x: x.value)
        elif c.kind == "max_len":
            best[c.kind] = min(best.get(c.kind, c), c, key=lambda x: x.value)
        elif c.kind == "align":
            prev = best.get(c.kind)
            if prev is None or c.value > prev.value:
                best[c.kind] = c
        else:
            best.setdefault(c.kind, c)
    return list(best.values())


def satisfies(data: bytes, constraints: list) -> bool:
    n = len(data)
    for c in constraints:
        if c.kind == "min_len" and n < c.value:
            return False
        if c.kind == "max_len" and n > c.value:
            return False
        if c.kind == "align" and c.value and n % c.value != 0:
            return False
        if c.kind == "magic" and not data.startswith(str(c.value).encode()):
            return False
    return True


def repair_seed(data: bytes, constraints: list, *, limit: int = 4096) -> tuple:
    """最小修复：前置魔数 → 截断 → 补齐 → 对齐。返回 (bytes, actions)。"""
    out = bytes(data)
    actions = []
    for c in constraints:
        if c.kind == "magic":
            magic = str(c.value).encode()
            if not out.startswith(magic):
                out = magic + out
                actions.append({"kind": "prepend_magic", "value": str(c.value)})
    for c in constraints:
        if c.kind == "max_len" and len(out) > c.value:
            out = out[: c.value]
            actions.append({"kind": "truncate", "to": c.value})
    for c in constraints:
        if c.kind == "min_len" and len(out) < c.value:
            out = out + b"\x00" * (c.value - len(out))
            actions.append({"kind": "pad", "to": c.value})
    for c in constraints:
        if c.kind == "align" and c.value and len(out) % c.value:
            pad = c.value - (len(out) % c.value)
            out = out + b"\x00" * pad
            actions.append({"kind": "align", "to": c.value, "padded": pad})
    if len(out) > limit:
        out = out[:limit]
        actions.append({"kind": "truncate_limit", "to": limit})
    return out, actions


def build_plan(index, seeds: list, *, limit_sites: int = 8,
               source_loader=None, seed_limit: int = 8) -> list:
    """为前 limit_sites 个调用点生成 reach plan（读不到源码就跳过，不猜）。"""
    plans = []
    sites = list(getattr(index, "call_sites", []) or [])[:limit_sites]
    for site in sites:
        path = site.get("file")
        line = int(site.get("line") or 0)
        source = ""
        if source_loader is not None:
            try:
                source = source_loader(path) or ""
            except Exception:
                source = ""
        if not source or not line:
            plans.append({"site": site, "constraints": [], "seeds": [],
                          "missing_source": True})
            continue
        cons = mine_guards(source, site_line=line)
        plan = {"site": site, "constraints": [c.to_dict() for c in cons], "seeds": []}
        for s in seeds[:seed_limit]:
            data = s.get("data") or b""
            if satisfies(data, cons):
                plan["seeds"].append({"sha256": hashlib.sha256(data).hexdigest(),
                                      "origin": s.get("source") or s.get("origin") or "seed",
                                      "repaired": False, "actions": [],
                                      "predicted": "satisfies"})
                continue
            fixed, actions = repair_seed(data, cons)
            if actions and satisfies(fixed, cons):
                plan["seeds"].append({"sha256": hashlib.sha256(fixed).hexdigest(),
                                      "origin": s.get("source") or s.get("origin") or "seed",
                                      "repaired": True, "actions": actions,
                                      "predicted": "repaired"})
        if not plan["seeds"]:
            plan["seeds"].append({"sha256": "", "origin": "none", "repaired": False,
                                  "actions": [], "predicted": "no_seed_satisfies"})
        plans.append(plan)
    return plans


def plan_from_outdir(outdir, target, *, limit_sites: int = 8) -> dict:
    """从一次 Discovery 产物（callsites.json + corpus/）生成 reach_plan.json。

    只读：源码（target 下的 file）、调用点台账、语料目录；不执行目标、不联网。
    """
    import json
    import pathlib

    out = pathlib.Path(outdir)
    target = pathlib.Path(target)
    ledger_path = out / "callsites.json"
    if not ledger_path.is_file():
        return {"schema": "vulnmap.reach_plan.v1", "error": "callsites_missing",
                "plans": []}
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))

    class _Idx:
        call_sites = list(ledger.get("sites") or [])

    seeds = []
    corpus = out / "corpus"
    if corpus.is_dir():
        for p in sorted(corpus.iterdir()):
            if p.is_file():
                seeds.append({"data": p.read_bytes(), "source": "corpus/" + p.name})

    def _load(path):
        p = target / str(path or "")
        if not p.is_file():
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")

    plans = build_plan(_Idx(), seeds, limit_sites=limit_sites,
                       source_loader=_load)
    doc = {
        "schema": "vulnmap.reach_plan.v1",
        "target": str(target),
        "sites_total": len(_Idx.call_sites),
        "sites_planned": len(plans),
        "seeds_available": len(seeds),
        "with_constraints": sum(1 for p in plans if p.get("constraints")),
        "with_repaired": sum(1 for p in plans
                            for s in p.get("seeds") or () if s.get("repaired")),
        "no_seed": sum(1 for p in plans
                       for s in p.get("seeds") or ()
                       if s.get("predicted") == "no_seed_satisfies"),
        "note": "预测不等于命中：命中与否以真实崩溃栈/覆盖率对账为准",
        "plans": plans,
    }
    (out / "reach_plan.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")
    return doc
