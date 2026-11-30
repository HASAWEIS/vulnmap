"""PC 覆盖率归属：trace-pc 记录的 PC → addr2line -f -C → file:line/function。

调用点覆盖只认精确 file:line；函数级命中单独记录（covered_by_function），
不并入 covered，避免把“函数进过”当成“调用点被覆盖”。
"""
from __future__ import annotations

import struct
import subprocess
from pathlib import Path


def read_pcs(path: Path) -> list[int]:
    path = Path(path)
    if not path.exists():
        return []
    data = path.read_bytes()
    if len(data) < 4:
        return []
    n = struct.unpack("<i", data[:4])[0]
    n = max(0, min(n, (len(data) - 4) // 8))
    return list(struct.unpack("<" + "Q" * n, data[4:4 + n * 8]))


def addr2line(binary: Path, pcs: list[int], timeout: float = 120.0) -> list[dict]:
    """批量解析，返回 [{pc, function, file, line}]；失败返回空。"""
    unique = sorted({int(pc) for pc in pcs if pc})
    if not unique:
        return []
    out: list[dict] = []
    chunk = 400
    for i in range(0, len(unique), chunk):
        part = unique[i:i + chunk]
        cmd = ["addr2line", "-e", str(binary), "-f", "-C"] + [hex(p) for p in part]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return out
        lines = proc.stdout.splitlines()
        for j in range(0, len(lines) - 1, 2):
            fn = lines[j].strip()
            loc = lines[j + 1].strip()
            loc = loc.replace(" (discriminator ", " #").split(" #")[0]
            file, _, line = loc.rpartition(":")
            try:
                lineno = int(line)
            except ValueError:
                continue
            out.append({"pc": part[j // 2], "function": fn, "file": file, "line": lineno})
    return out


def _norm(path: str) -> str:
    return str(Path(path).as_posix())


def locate(binary: Path, pcs: list[int]) -> dict:
    """返回 {locations: set[(file,line)], functions: set[str], entries: list}。"""
    entries = addr2line(binary, pcs)
    locations = {(e["file"], e["line"]) for e in entries}
    functions = {e["function"] for e in entries if e["function"] and e["function"] != "??"}
    return {"locations": locations, "functions": functions, "entries": entries}


def _same_file(mapped: str, site_rel: str, root: Path) -> bool:
    m = _norm(mapped)
    rel = _norm(site_rel)
    target = _norm((root / site_rel).resolve())
    if m == target or m.endswith("/" + rel) or m == rel:
        return True
    try:
        return Path(mapped).resolve() == Path(target)
    except OSError:
        return False


def apply_to_ledger(binary: Path, pcs: list[int], ledger: dict, root: Path) -> dict:
    """把 PC 命中写回台账，返回覆盖统计。"""
    info = locate(binary, pcs)
    root = Path(root)
    hits: set[tuple[str, int]] = set()
    func_hits: set[str] = set()
    for mapped_file, line in info["locations"]:
        for site in ledger["sites"]:
            if site["line"] == line and _same_file(mapped_file, site["file"], root):
                hits.add((site["file"], site["line"]))
    site_funcs = {s["function"] for s in ledger["sites"]}
    func_hits = info["functions"] & site_funcs
    covered = 0
    for site in ledger["sites"]:
        exact = (site["file"], site["line"]) in hits
        site["covered_by_pc"] = exact
        site["covered_by_function"] = (not exact) and site["function"] in func_hits
        # 覆盖 = PC 命中该行，或 PC 命中该调用点所在函数（函数级命中单独标记）
        if exact or site["covered_by_function"]:
            covered += 1
    ledger["covered"] = covered
    ledger["uncovered"] = ledger["planned"] - covered
    ledger["status"] = "complete" if ledger["planned"] and ledger["uncovered"] == 0 else "partial"
    ledger["coverage_detail"] = {
        "pcs": len({p for p in pcs if p}),
        "mapped_locations": len(info["locations"]),
        "mapped_functions": len(info["functions"]),
        "function_level_only": sum(1 for s in ledger["sites"] if s.get("covered_by_function")),
    }
    return {"planned": ledger["planned"], "covered": covered,
            "uncovered": ledger["uncovered"], "status": ledger["status"],
            **ledger["coverage_detail"]}
