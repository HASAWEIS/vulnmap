"""D4：固定结构报告（report.json + report.md）。

结构固定为：
  (1) 分析完整性：静态档案、调用点、输入构造/执行
  (2) 风险统计：planned / covered / confirmed / weakened / excluded
  (3) 发现条目：函数、file:line、类型、读写、栈哈希、复现次数

报告只写证据；崩溃数不等于高危数，severity 不在此处按崩溃数推定。
"""
from __future__ import annotations

import json
import time
from pathlib import Path


def build(profile: dict, ledger: dict, triages: list[dict],
          fuzz_stats: dict | None = None, reviews: list[dict] | None = None) -> dict:
    planned = ledger.get("planned", 0)
    covered = ledger.get("covered", 0)
    uncovered = ledger.get("uncovered", planned - covered)
    confirmed = [t for t in triages if t.get("verdict") == "confirmed"]
    weakened = [t for t in triages if t.get("verdict") == "weakened"]
    excluded = [t for t in triages if t.get("verdict") == "excluded"]
    needs_human = [t for t in triages if t.get("verdict") == "needs_human"]

    static_status = "complete" if (profile.get("sources") or profile.get("binaries")) else "partial"
    sites_status = "complete" if planned and uncovered == 0 else "partial"
    exec_status = "complete" if (fuzz_stats or {}).get("execs", 0) > 0 else "partial"

    static_done = bool(profile.get("sources") or profile.get("binaries"))
    completeness = [
        {"stage": "静态档案", "planned": 1,
         "covered": 1 if static_done else 0,
         "uncovered": 0 if static_done else 1,
         "status": static_status,
         "detail": f"sources={profile.get('source_count', 0)} "
                   f"binaries={len(profile.get('binaries', []))} "
                   f"entries={len(profile.get('entries', []))}"},
        {"stage": "调用点", "planned": planned, "covered": covered,
         "uncovered": uncovered, "status": sites_status,
         "detail": f"coverage={covered}/{planned}"},
        {"stage": "输入构造/执行", "planned": planned, "covered": covered,
         "uncovered": uncovered, "status": exec_status,
         "detail": f"execs={(fuzz_stats or {}).get('execs', 0)} "
                   f"corpus={(fuzz_stats or {}).get('corpus_files', 0)}"},
    ]

    findings = []
    for t in triages:
        findings.append({
            "function": t.get("function", "?"),
            "file": t.get("file", "?"),
            "line": t.get("line", 0),
            "crash_type": t.get("crash_type", "unknown"),
            "access": t.get("access"),
            "access_size": t.get("access_size"),
            "stack_hash": t.get("stack_hash", ""),
            "reproduced": t.get("reproduced", 0),
            "repeats": t.get("repeats", 3),
            "verdict": t.get("verdict"),
            "build_clean": t.get("build_clean", False),
            "input_sha256": t.get("input_sha256"),
        })

    risk = {
        "planned": planned,
        "covered": covered,
        "uncovered": uncovered,
        "confirmed": len(confirmed),
        "weakened": len(weakened),
        "excluded": len(excluded),
        "needs_human": len(needs_human),
        "crashes": len(triages),
    }
    return {
        "target": profile.get("target"),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "binaries": profile.get("binaries", []),
        "entries": profile.get("entries", []),
        "formats": profile.get("formats", []),
        "analysis_completeness": completeness,
        "risk_stats": risk,
        "counts": risk,  # 兼容旧调用
        "findings": findings,
        "reviews": reviews or [],
        "fuzz": fuzz_stats or {},
        "note": ("崩溃条数只是候选数量；confirmed 仅表示写入型越界在干净构建 3/3 复现，"
                 "weakened 表示读/UB；严重级别需另行评审，不在本报告按崩溃数推定。"),
    }


def write(report: dict, outdir: Path) -> dict:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    r = report.get("risk_stats", report.get("counts", {}))
    lines = [f"# Discovery 报告：{report.get('target')}", "",
             f"生成时间：{report.get('generated_at', '')}", "",
             "## 1. 分析完整性", "",
             "| 阶段 | planned | covered | uncovered | 状态 | 说明 |",
             "|---|---:|---:|---:|---|---|"]
    for row in report["analysis_completeness"]:
        lines.append(f"| {row['stage']} | {row['planned']} | {row['covered']} | "
                     f"{row['uncovered']} | {row['status']} | {row.get('detail', '')} |")

    lines += ["", "## 2. 风险统计", "",
              "| planned | covered | uncovered | confirmed | weakened | excluded | needs_human |",
              "|---:|---:|---:|---:|---:|---:|---:|",
              f"| {r.get('planned', 0)} | {r.get('covered', 0)} | {r.get('uncovered', 0)} | "
              f"{r.get('confirmed', 0)} | {r.get('weakened', 0)} | "
              f"{r.get('excluded', 0)} | {r.get('needs_human', 0)} |",
              "", f"> {report.get('note', '')}", "",
              "## 3. 发现条目", ""]
    if not report["findings"]:
        lines.append("（无）")
    for f in report["findings"]:
        lines += [f"### {f['function']} @ {f['file']}:{f['line']}", "",
                  f"- 类型：{f['crash_type']}",
                  f"- 读写：{f.get('access') or 'N/A'}"
                  + (f" of size {f['access_size']}" if f.get("access_size") else ""),
                  f"- 栈哈希：{f['stack_hash']}",
                  f"- 复现：{f['reproduced']}/{f['repeats']}"
                  + ("（干净构建）" if f.get("build_clean") else "（复用构建）"),
                  f"- 结论：{f['verdict']}", ""]
    (outdir / "report.md").write_text("\n".join(lines) + "\n")
    return {"json": str(outdir / "report.json"), "md": str(outdir / "report.md")}
