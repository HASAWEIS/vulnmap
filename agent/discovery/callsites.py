"""D1：危险调用点台账（callsites.json）。

危险函数表来自 `agent.rules.dangerous`（v2，单一权威口径），本模块只负责扫描。
表 v2 相对 v1 的变化见 `agent/rules/dangerous.py` 与 `docs/CALLSITES-V2.md`：
补 `memset` 等 15 个函数，并把"非函数型写点"（数组下标写 / 指针算术写）纳入台账。

评分：`score = 权重 ×（可达?2:1）×（参数可控?2:1）`
- 可达：从 main 出发的近似调用图 BFS；
- 可控：实参（或写点表达式）含 data/buf/input/len/size/n/p/src/index/offset 等词。

覆盖率台账恒给出 planned / covered / uncovered / status(complete|partial)，
并新增 `table_version` / `categories` / `write_truncated`，便于报告复核用的是哪一版表。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..rules.dangerous import DANGEROUS, TABLE_VERSION, cwe_of
from .profile import _line_of, _strip_comments, iter_functions

CALL_FILES = {".c", ".cc", ".cpp"}
CONTROL_TOKENS = {"data", "buf", "input", "len", "size", "n", "p", "src"}
#: 下标/偏移量常见的循环变量与偏移名（写点"可控"判定用，不参与函数表）
INDEX_TOKENS = {"i", "j", "k", "idx", "index", "count", "pos", "off", "offset",
                "width", "height", "depth", "stride", "row", "col", "cursor"}

#: 非函数型写点（v2 新增）：数组下标写 / 指针算术写
WRITE_CATEGORY = "write"
WRITE_WEIGHT = 2
WRITE_LIMIT_PER_FUNCTION = 1
WRITE_TOTAL_LIMIT = 400

_ASSIGN_OP = r"(?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|=(?!=))"
_INDEX_WRITE = re.compile(
    r"\b([A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*|\s*\.\s*[A-Za-z_]\w*)?)\s*"
    r"\[([^\[\]\n]{1,80})\]"
    r"(?:\s*\.\s*[A-Za-z_]\w*)*\s*" + _ASSIGN_OP)
_PTR_WRITE = re.compile(
    r"\*\s*(?:\(\s*([^()\n]{1,80})\s*\)|([A-Za-z_]\w*))\s*" + _ASSIGN_OP)
_TYPE_PREFIX = re.compile(
    r"(?:^|[;{}])\s*(?:static\s+|const\s+|volatile\s+|unsigned\s+|signed\s+|"
    r"register\s+|struct\s+\w+\s+|union\s+\w+\s+|enum\s+\w+\s+)*"
    r"(?:void|char|short|int|long|float|double|size_t|ssize_t|uint\d+_t|"
    r"int\d+_t|bool|u?intptr_t|FILE|DIR|va_list|jmp_buf|G[A-Za-z]+|T[A-Z][A-Za-z]*)"
    r"(?:\s*\*)*\s*$")


def _call_args(clean: str, open_paren: int) -> str:
    """从 '(' 起做括号匹配，返回实参文本（上限 240 字符）。"""
    depth, i = 0, open_paren
    while i < len(clean):
        ch = clean[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return clean[open_paren + 1:i].strip()[:240]
        i += 1
    return clean[open_paren + 1:open_paren + 241].strip()


def _controlled(args: str) -> bool:
    words = set(re.findall(r"[A-Za-z_]\w*", args))
    return bool(words & CONTROL_TOKENS)


def _controlled_write(expr: str) -> bool:
    """写点是否"可控"：下标/指针表达式里出现数据词或索引词（排除纯常量下标）。"""
    words = set(re.findall(r"[A-Za-z_]\w*", expr))
    return bool(words & (CONTROL_TOKENS | INDEX_TOKENS))


def _is_dynamic(expr: str) -> bool:
    """纯数字/纯常量下标不算写点（`out[4] = 0` 这类固定偏移降噪）。"""
    body = expr.strip()
    if not body:
        return False
    # 去掉数字、字符常量、十六进制、移位与算术符号后，还剩标识符才算动态
    residue = re.sub(r"0[xX][0-9a-fA-F]+|\d+|[+\-*/%<>&|^~!()\[\]\s]", "", body)
    return bool(re.search(r"[A-Za-z_]", residue))


def _function_spans(text: str) -> list[dict]:
    clean = _strip_comments(text)
    spans = []
    for name, start in iter_functions(text):
        closer = clean.find("{", start)
        if closer < 0:
            continue
        depth, i = 0, closer
        while i < len(clean):
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        spans.append({"name": name, "start": start, "end": i})
    spans.sort(key=lambda s: s["start"])
    return spans


def _owner(spans: list[dict], offset: int) -> str:
    best = None
    for s in spans:
        if s["start"] <= offset < s["end"]:
            if best is None or s["start"] > best["start"]:
                best = s
    return best["name"] if best else "?"


def _reachable_names(files_text: dict[str, str], spans_by_file: dict[str, list[dict]]) -> set[str]:
    names = {s["name"] for spans in spans_by_file.values() for s in spans}
    graph: dict[str, set[str]] = {n: set() for n in names}
    for rel, spans in spans_by_file.items():
        clean = _strip_comments(files_text[rel])
        for s in spans:
            body = clean[s["start"]:s["end"]]
            called = set(re.findall(r"([A-Za-z_]\w*)\s*\(", body))
            graph[s["name"]] |= (called & names) - {s["name"]}
    reach: set[str] = set()
    stack = ["main"] if "main" in names else []
    while stack:
        cur = stack.pop()
        if cur in reach:
            continue
        reach.add(cur)
        stack.extend(graph.get(cur, ()))
    return reach


def write_sites(rel: str, text: str, clean: str, spans: list[dict],
                reachable: set[str]) -> list[dict]:
    """非函数型写点：数组下标写（动态下标）与指针算术写。

    每个函数最多 1 个（取函数体内第一个），避免大函数把候选池刷爆。
    声明初始化（`int a[10] = {0}`）、纯常量下标、比较运算符都不算。
    """
    out: list[dict] = []
    if not spans:
        return out
    per_function: dict[str, int] = {}

    def _record(kind: str, expr: str, idx: int):
        function = _owner(spans, idx)
        # 函数归属失败时仍保留写点（行号可信）：记 owner_unknown，不参与"每函数 1 个"限额
        unknown_owner = function == "?"
        if not unknown_owner and per_function.get(function, 0) >= WRITE_LIMIT_PER_FUNCTION:
            return
        # 声明初始化：匹配位置前是类型前缀，或右侧以 '{' 开头 → 跳过
        head = clean[max(0, idx - 60):idx]
        if _TYPE_PREFIX.search(head):
            return
        tail = clean[idx:idx + 120]
        if re.search(r"=\s*\{", tail):
            return
        if not unknown_owner:
            per_function[function] = per_function.get(function, 0) + 1
        controlled = _controlled_write(expr)
        reach = function in reachable
        out.append({
            "function": function,
            "file": rel,
            "line": _line_of(text, idx),
            "callee": kind,
            "category": WRITE_CATEGORY,
            "args": expr.strip()[:240],
            "controlled": controlled,
            "reachable": reach,
            "score": WRITE_WEIGHT * (2 if reach else 1) * (2 if controlled else 1),
            "cwe": cwe_of(kind) if kind in DANGEROUS else "CWE-122",
            "owner_unknown": unknown_owner,
            "status": "unanalyzed",
        })

    for m in _INDEX_WRITE.finditer(clean):
        expr = m.group(2)
        if not _is_dynamic(expr):
            continue
        line_head = clean[clean.rfind("\n", 0, m.start()) + 1:m.start()]
        if line_head.lstrip().startswith("#"):
            continue
        _record("[]=", expr, m.start())
    for m in _PTR_WRITE.finditer(clean):
        expr = m.group(1) or m.group(2) or ""
        if not _is_dynamic(expr):
            continue
        line_head = clean[clean.rfind("\n", 0, m.start()) + 1:m.start()]
        if line_head.lstrip().startswith("#"):
            continue
        _record("*=", expr, m.start())
    return out


def _function_calls(rel: str, text: str, clean: str, spans: list[dict],
                    reachable: set[str]) -> list[dict]:
    sites: list[dict] = []
    for callee, (category, weight) in DANGEROUS.items():
        start = 0
        while True:
            idx = clean.find(callee, start)
            if idx < 0:
                break
            start = idx + 1
            # 必须是完整标识符调用
            before = clean[idx - 1] if idx > 0 else " "
            if before.isalnum() or before == "_":
                continue
            open_paren = idx + len(callee)
            while open_paren < len(clean) and clean[open_paren] in " \t\r\n":
                open_paren += 1
            if open_paren >= len(clean) or clean[open_paren] != "(":
                continue
            args = _call_args(clean, open_paren)
            function = _owner(spans, idx)
            controlled = _controlled(args)
            reach = function in reachable
            sites.append({
                "function": function,
                "file": rel,
                "line": _line_of(text, idx),
                "callee": callee,
                "category": category,
                "args": args,
                "controlled": controlled,
                "reachable": reach,
                "score": weight * (2 if reach else 1) * (2 if controlled else 1),
                "cwe": cwe_of(callee),
                "status": "unanalyzed",
            })
    return sites


def scan_texts(texts: dict[str, str]) -> dict:
    """对 {相对路径: 源码文本} 扫描，返回台账 dict（不读盘）。"""
    spans_by_file = {rel: _function_spans(text) for rel, text in texts.items()}
    reachable = _reachable_names(texts, spans_by_file)

    sites: list[dict] = []
    for rel, text in texts.items():
        clean = _strip_comments(text)
        spans = spans_by_file[rel]
        sites.extend(_function_calls(rel, text, clean, spans, reachable))
        sites.extend(write_sites(rel, text, clean, spans, reachable))

    sites.sort(key=lambda s: (-s["score"], s["file"], s["line"], s["callee"]))
    truncated = False
    if len(sites) > WRITE_TOTAL_LIMIT:
        kept, seen_write = [], 0
        for s in sites:
            if s["category"] == WRITE_CATEGORY:
                if seen_write >= WRITE_TOTAL_LIMIT:
                    truncated = True
                    continue
                seen_write += 1
            kept.append(s)
        sites = kept
    for i, s in enumerate(sites):
        s["id"] = f"{s['file']}:{s['line']}:{s['callee']}#{i}"

    categories: dict[str, int] = {}
    for s in sites:
        categories[s["category"]] = categories.get(s["category"], 0) + 1
    planned = len(sites)
    return {
        "table_version": TABLE_VERSION,
        "planned": planned,
        "covered": 0,
        "uncovered": planned,
        "status": "partial" if planned else "complete",
        "categories": categories,
        "write_truncated": truncated,
        "sites": sites,
    }


def scan(target: Path) -> dict:
    target = Path(target).resolve()
    files = sorted(p for p in target.rglob("*")
                   if p.is_file() and p.suffix in CALL_FILES
                   and ".git" not in p.parts and "__pycache__" not in p.parts)

    texts: dict[str, str] = {}
    for path in files:
        rel = path.relative_to(target).as_posix()
        try:
            texts[rel] = path.read_text(errors="ignore")
        except OSError:
            continue
    ledger = scan_texts(texts)
    ledger["target"] = target.name
    return ledger


def apply_coverage(ledger: dict, hits: set[tuple[str, int]]) -> dict:
    """hits: addr2line 命中的 (file, line) 集合。"""
    covered = 0
    for s in ledger["sites"]:
        hit = (s["file"], s["line"]) in hits
        s["covered_by_pc"] = hit
        if hit:
            covered += 1
    ledger["covered"] = covered
    ledger["uncovered"] = ledger["planned"] - covered
    ledger["status"] = "complete" if ledger["uncovered"] == 0 and ledger["planned"] else "partial"
    return ledger


def write(ledger: dict, out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(ledger, ensure_ascii=False, indent=2) + "\n")
    return out
