#!/usr/bin/env python3
"""CALLSITES v1 → v2 回归对照（可复跑，输出 JSON + Markdown）。

对照口径：
- v1：12 个函数（无 memset/calloc/strncpy…）、无写点、全局 score 降序取 top-8；
- v2：`agent.rules.dangerous` 全表、含数组下标写/指针写、`campaign.select_sites`
  分层轮转取 top-8。

命中判据（对案例真值 sink）：
- exact：候选中存在同一行；
- near：|候选行 - 真值行| ≤ 3（补丁上下文行号漂移）；
- func：候选所属函数名等于真值符号（仅当真值符号是函数名时判定）。

用法：
    python3 scripts/regress_callsites_v2.py [--json out.json] [--md out.md]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.discovery import callsites as d1  # noqa: E402
from agent.discovery.campaign import select_sites  # noqa: E402
from agent.discovery.profile import _line_of, _strip_comments  # noqa: E402

#: v1 的 12 个危险函数（不来自 rules，硬编码以保持"旧口径"可复算）
V1_DANGEROUS = {
    "memcpy": ("copy", 3), "memmove": ("copy", 3), "strcpy": ("copy", 3),
    "strcat": ("copy", 3), "sprintf": ("format", 3), "vsprintf": ("format", 3),
    "snprintf": ("format", 2), "malloc": ("alloc", 1), "realloc": ("alloc", 1),
    "read": ("input", 2), "fread": ("input", 2), "recv": ("input", 2),
}

#: 真值符号是"函数名"而非库函数时，仍允许按函数名判命中
FUNC_TRUTH = {
    "ConvertPrimitiveToPath", "ofpbuf_insert", "pdfi_open_CIDFont_substitute_file",
    "enqueue_lr_jobs", "bmffimage.cpp", "TGAHandler", "do_uncompress_block",
    "asn_build_header", "pdfi_read_cff_real", "BlobToImage", "TranslateTextEx",
    "dwg_obj_generic_to_object", "bit_read_RL", "utf8ToUtf16", "do_GET",
    "json_cquote", "BmffImage", "TracePoint",
}


def scan_v1(rel: str, text: str) -> list[dict]:
    """v1 口径：只扫 12 个函数，无写点。"""
    spans = d1._function_spans(text)
    clean = _strip_comments(text)
    reachable = d1._reachable_names({rel: text}, {rel: spans})
    sites: list[dict] = []
    for callee, (category, weight) in V1_DANGEROUS.items():
        start = 0
        while True:
            idx = clean.find(callee, start)
            if idx < 0:
                break
            start = idx + 1
            before = clean[idx - 1] if idx > 0 else " "
            if before.isalnum() or before == "_":
                continue
            paren = idx + len(callee)
            while paren < len(clean) and clean[paren] in " \t\r\n":
                paren += 1
            if paren >= len(clean) or clean[paren] != "(":
                continue
            args = d1._call_args(clean, paren)
            function = d1._owner(spans, idx)
            sites.append({
                "function": function, "file": rel, "line": _line_of(text, idx),
                "callee": callee, "category": category, "args": args,
                "score": weight * (2 if function in reachable else 1)
                         * (2 if d1._controlled(args) else 1),
            })
    sites.sort(key=lambda s: (-s["score"], s["line"], s["callee"]))
    return sites


def locate_case_file(case_dir: Path, rel_from_case: str) -> Path | None:
    base = Path(rel_from_case).name
    src = case_dir / "src"
    if not src.is_dir():
        return None
    hits = [p for p in src.rglob(base) if p.is_file()]
    if not hits:
        return None
    return min(hits, key=lambda p: len(str(p)))


def judge(top: list[dict], line: int, symbol: str) -> str:
    if any(int(s.get("line") or 0) == line for s in top):
        return "exact"
    if any(abs(int(s.get("line") or 0) - line) <= 3 for s in top):
        return "near"
    if symbol in FUNC_TRUTH and any(str(s.get("function") or "") == symbol for s in top):
        return "func"
    return "miss"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=Path)
    ap.add_argument("--md", type=Path)
    ap.add_argument("--max-sites", type=int, default=8)
    args = ap.parse_args()

    rows: list[dict] = []

    # 1) 受控 fixture：真值 vuln_parser.c:16 memcpy
    fixture = ROOT / "fixtures/discovery/vuln_parser.c"
    if fixture.is_file():
        text = fixture.read_text(errors="ignore")
        v1 = scan_v1("vuln_parser.c", text)[: args.max_sites]
        v2l = d1.scan_texts({"vuln_parser.c": text})
        v2 = select_sites(v2l["sites"], args.max_sites)
        rows.append({"case": "fixture", "sink": "vuln_parser.c:16", "truth": 16,
                     "v1": [f"{s['line']}:{s['callee']}" for s in v1],
                     "v2": [f"{s['line']}:{s['callee']}" for s in v2],
                     "v1_hit": judge(v1, 16, "memcpy"),
                     "v2_hit": judge(v2, 16, "memcpy"),
                     "planned": [len(scan_v1("vuln_parser.c", text)), v2l["planned"]]})

    # 2) workspace 案例：真值 sink 来自 case.json
    for case_json in sorted((ROOT / "workspace").glob("*/artifacts/report/case.json")):
        case_dir = case_json.parents[2]
        try:
            doc = json.loads(case_json.read_text())
        except Exception:  # noqa: BLE001
            continue
        sink = doc.get("sink") or {}
        rel, line = str(sink.get("file") or ""), int(sink.get("line") or 0)
        symbol = Path(str(sink.get("symbol") or "")).name
        if not rel or not line:
            continue
        path = locate_case_file(case_dir, rel)
        if path is None:
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        if line > len(text.splitlines()):
            continue
        name = path.name
        v1 = scan_v1(name, text)[: args.max_sites]
        v2l = d1.scan_texts({name: text})
        v2 = select_sites(v2l["sites"], args.max_sites)
        rows.append({
            "case": case_dir.name, "sink": f"{name}:{line}", "truth": line,
            "v1": [f"{s['line']}:{s['callee']}" for s in v1],
            "v2": [f"{s['line']}:{s['callee']}" for s in v2],
            "v1_hit": judge(v1, line, symbol), "v2_hit": judge(v2, line, symbol),
            "planned": [len(scan_v1(name, text)), v2l["planned"]],
        })

    def count(key: str, val: str) -> int:
        return sum(1 for r in rows if r[key] == val)

    summary = {
        "max_sites": args.max_sites,
        "cases": len(rows),
        "v1_exact": count("v1_hit", "exact"), "v2_exact": count("v2_hit", "exact"),
        "v1_any": sum(1 for r in rows if r["v1_hit"] != "miss"),
        "v2_any": sum(1 for r in rows if r["v2_hit"] != "miss"),
        "planned_v1": sum(r["planned"][0] for r in rows),
        "planned_v2": sum(r["planned"][1] for r in rows),
    }

    out = {"summary": summary, "rows": rows}
    if args.json:
        args.json.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n")

    lines = ["# CALLSITES v1 → v2 回归对照", "",
             f"- 样本：{summary['cases']}（fixture + workspace 案例单文件）",
             f"- top-{args.max_sites} 精确命中：v1 {summary['v1_exact']} → v2 {summary['v2_exact']}",
             f"- top-{args.max_sites} 任一命中（exact/near/func）：v1 {summary['v1_any']} → v2 {summary['v2_any']}",
             f"- 台账点总数（同一批文件）：v1 {summary['planned_v1']} → v2 {summary['planned_v2']}",
             "", f"| 案例 | 真值 | v1 判定 | v2 判定 | 台账 v1→v2 |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['case']} | {r['sink']} | {r['v1_hit']} | {r['v2_hit']} | "
                     f"{r['planned'][0]} → {r['planned'][1]} |")
    md = "\n".join(lines) + "\n"
    if args.md:
        args.md.write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
