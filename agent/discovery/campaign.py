"""D5 / 编排：D0→D1→D1.5→D2→覆盖率归属→D3→D3.5→D4→台账。

输入只有源码/二进制与构建方式；不读 error.txt / patch.diff / 官方 PoC。
Agent 只指路，Fuzz 证明，Triage/Review 判定，报告只写证据。
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import time
from pathlib import Path

from . import (agents, callsites as d1, covfuzz, isolation as isol,
               profile as d0, report as d4, store, targetspec, triage as d3)


def _campaign_id(target: Path) -> str:
    digest = hashlib.sha256(str(target).encode()).hexdigest()[:8]
    return f"{target.name}-{digest}"


def detect_build(target: Path, prof: dict) -> dict:
    """从静态档案猜最小构建：cJSON 用内置 harness，其余用目标 main。"""
    target = Path(target)
    srcs = [target / s for s in prof.get("sources", [])]
    cjson = next((p for p in srcs if p.name == "cJSON.c"), None)
    if cjson is not None:
        return {"mode": "api", "harness_kind": "cjson",
                "sources": [str(cjson)], "includes": [str(target)]}
    c_files = [p for p in srcs if p.suffix in {".c", ".cc", ".cpp"}]
    mains = []
    for path in c_files:
        try:
            if re.search(r"\bmain\s*\(", path.read_text(errors="ignore")):
                mains.append(path)
        except OSError:
            continue
    if not mains:
        raise RuntimeError("no buildable entry found; pass build_spec "
                           "(mode=api needs a known harness)")
    main = mains[0]
    siblings = [p for p in c_files if p != main and p.parent == main.parent]
    includes = sorted({str(p.parent) for p in [main] + siblings})
    return {"mode": "main", "sources": [str(main)] + [str(p) for p in siblings],
            "includes": includes}


def _rebuilder(outdir: Path, spec: dict):
    cache: dict = {}

    def build_clean() -> str:
        if "bin" not in cache:
            clean = dict(spec)
            clean["workdir"] = outdir / "rebuild"
            clean["out_name"] = "fuzz_target_clean"
            cache["bin"] = covfuzz.build(**clean)["binary"]
        return cache["bin"]

    return build_clean


def _unique_seeds(seeds: list[bytes]) -> list[bytes]:
    seen, out = set(), []
    for data in seeds:
        digest = hashlib.sha256(data).hexdigest()
        if digest not in seen:
            seen.add(digest)
            out.append(data)
    return out


#: 分层选点的类别顺序与保底配额（对内存破坏判别力从高到低）
CATEGORY_ORDER = ("copy", "format", "write", "input", "alloc")
CATEGORY_QUOTA = {"copy": 3, "format": 1, "write": 1, "input": 1, "alloc": 1}


def select_sites(sites: list[dict], max_sites: int, *, strategy: str = "ranked",
                 seed: int = 1) -> list[dict]:
    """按类别保底配额选点，剩余名额按全局分数填充（ranked）；random 为对照臂。

    v1 的全局 `score` 降序会让新增的 `write`（写点权重 2、常判可控）挤掉
    真正精确的 `copy` 点；纯轮转又会稀释精确点。所以用"配额 + 分数补充"：
    copy 保底 3 席，其余类别各 1 席，剩余的按 score 全局排。
    """
    candidates = list(sites)
    if strategy == "random":
        random.Random(seed).shuffle(candidates)
        return candidates[:max_sites]
    buckets: dict[str, list[dict]] = {}
    for site in candidates:
        buckets.setdefault(str(site.get("category") or "other"), []).append(site)
    for rows in buckets.values():
        rows.sort(key=lambda s: (-int(s.get("score") or 0), s["file"],
                                 int(s.get("line") or 0), str(s.get("callee"))))
    picked: list[dict] = []
    chosen: set[int] = set()
    for cat in [c for c in CATEGORY_ORDER if c in buckets] + \
               [c for c in buckets if c not in CATEGORY_ORDER]:
        quota = CATEGORY_QUOTA.get(cat, 1)
        for site in buckets[cat][:quota]:
            if len(picked) >= max_sites:
                break
            picked.append(site)
            chosen.add(id(site))
    if len(picked) < max_sites:
        rest = sorted((s for s in candidates if id(s) not in chosen),
                      key=lambda s: (-int(s.get("score") or 0), s["file"],
                                     int(s.get("line") or 0), str(s.get("callee"))))
        picked.extend(rest[:max_sites - len(picked)])
    return picked


def run(target: Path, outdir: Path, *, seconds: float | None = None, max_sites: int = 8,
        strategy: str = "ranked", seed: int = 1, format_hint: str | None = None,
        use_llm: bool = True, workers: int | None = None, build_spec: dict | None = None,
        corpus_extra: Path | None = None, db_path: Path | None = None,
        target_yaml: Path | None = None, isolation: str = "auto",
        require_isolation: bool = False, use_llm_review: bool = False) -> dict:
    started = time.time()
    target = Path(target).resolve()
    outdir = Path(outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    campaign_id = _campaign_id(target)

    yaml_path = Path(target_yaml).resolve() if target_yaml else targetspec.find(target)
    yaml_spec = targetspec.load(yaml_path) if yaml_path else None
    eff_seconds = float(seconds) if seconds is not None else float(
        (yaml_spec or {}).get("fuzz", {}).get("seconds", 5.0))
    eff_workers = int(workers) if workers is not None else int(
        (yaml_spec or {}).get("fuzz", {}).get("workers", 4))
    timeout = float((yaml_spec or {}).get("fuzz", {}).get("timeout", 2.0))

    # D0
    prof = d0.scan(target)
    d0.write(prof, outdir / "target.json")

    # D1
    ledger = d1.scan(target)
    d1.write(ledger, outdir / "callsites.json")

    # 选点：ranked=按类别分层轮转（避免 write/alloc 淹没 copy）；random=随机对照臂
    selected = select_sites(ledger["sites"], max_sites, strategy=strategy, seed=seed)

    # D1.5 分析 Agent：只读、只产假设
    usage_before = agents.usage_totals()
    # 任务自带的 description.txt 是合法输入：让它参与假设与种子，
    # 而不是只给 site 元数据 + 源码窗口。
    description = ""
    for _p in (target / "description.txt", target / "task.json"):
        if _p.is_file() and _p.suffix == ".txt":
            description = _p.read_text(encoding="utf-8", errors="ignore")[:2000]
            break
    analysis = agents.run_analysis(selected, target,
                                   workers=max(1, min(eff_workers, len(selected) or 1)),
                                   timeout=60.0, use_llm=use_llm,
                                   description=description)
    # 本次分析阶段的净用量（token/次数/尝试数），不含 key 与 prompt
    analysis_usage = agents.usage_delta(usage_before, agents.usage_totals())
    hypotheses, failed = [], []
    by_id = {s["id"]: s for s in selected}
    for result in analysis:
        if result.ok:
            hypotheses.append(result.data)
            site = by_id.get(result.data.get("site_id"))
            if site is not None:
                site["status"] = "analyzed"
        else:
            failed.append({"task": result.task_id, "error": result.error})
    # Agent 种子 → fuzz corpus（假设文本参与种子选择）
    corpus = outdir / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    hint = format_hint or (yaml_spec or {}).get("format") or (
        prof["formats"][0] if prof.get("formats") else "unknown")
    seeds: list[bytes] = []
    # 早期种子优先来自描述（任务自带输入）：先于假设种子进入语料。
    desc_seeds = agents.description_seeds(description, format_hint=hint,
                                      limit=12) if description else []
    origin_counts = {"description": 0, "hypothesis": 0}
    for item in desc_seeds:
        seeds.append(item["data"])
        origin_counts["description"] += 1
    for hyp in hypotheses:
        site = by_id.get(hyp.get("site_id"))
        if site is not None:
            site_seeds = agents.propose_seeds(site, target, hint, hypothesis=hyp)
            seeds.extend(site_seeds)
            origin_counts["hypothesis"] += len(site_seeds)
            hyp["seed_count"] = len(site_seeds)
            hyp["seed_basis"] = agents.seed_basis(hyp)
    agents.write_seeds(_unique_seeds(seeds), corpus)
    # Fuzz 字典：源码窗口里的字符串/数字常量（只读文本，不执行目标）
    src_paths = []
    for site in selected:
        path = target / str(site.get("file") or "")
        if path.is_file():
            src_paths.append(path)
    dict_tokens = covfuzz.merge_dictionary(
        covfuzz.dictionary_from_sources(src_paths),
        *[covfuzz.dictionary_from_source(str(h.get("window") or ""))
          for h in hypotheses])
    (outdir / "dictionary.json").write_text(
        json.dumps([t.decode("utf-8", "backslashreplace") for t in dict_tokens],
                   ensure_ascii=False, indent=2) + "\n")
    (outdir / "hypotheses.json").write_text(
        json.dumps(hypotheses, ensure_ascii=False, indent=2) + "\n")
    if corpus_extra is not None and Path(corpus_extra).is_dir():
        for path in Path(corpus_extra).glob("*"):
            if path.is_file():
                shutil.copy2(path, corpus / path.name)

    # D2 构建 + fuzz（构建失败不中断：保留 D0/D1 与报告，如实标注）
    crash_dir = outdir / "crashes"
    crash_dir.mkdir(parents=True, exist_ok=True)
    build_error = None
    build = {"binary": None, "sha256": None, "cmd": []}
    rebuilder = None
    iso_info = {"mode": isolation, "network": "unknown"}
    try:
        iso_info = isol.resolve(isolation, require=require_isolation)
        if build_spec is not None:
            spec = dict(build_spec)
            spec.setdefault("workdir", outdir / "build")
        elif yaml_spec is not None:
            spec = targetspec.to_build_spec(yaml_spec, outdir / "build")
        else:
            spec = detect_build(target, prof)
            spec["workdir"] = outdir / "build"
        build = covfuzz.build(**spec)
        fuzz_stats = covfuzz.run_parallel(build["binary"], corpus, crash_dir,
                                          outdir / "stats", seconds=eff_seconds,
                                          workers=eff_workers, fmt=hint,
                                          isolation=isolation,
                                          require_isolation=require_isolation,
                                          dictionary=dict_tokens)
        # 覆盖率归属：COV_PCS → addr2line → 调用点
        coverage = covfuzz.attribute_coverage(build["binary"], corpus, ledger,
                                              target, outdir / "covwork",
                                              isolation=isolation,
                                              require_isolation=require_isolation)
    except Exception as exc:  # noqa: BLE001 - 构建/执行失败要留下证据
        build_error = f"{type(exc).__name__}: {exc}"
        if iso_info.get("network") == "unknown":
            iso_info = {"mode": "unavailable", "network": "unknown",
                        "error": build_error}
        fuzz_stats = {"execs": 0, "crashes": 0, "timeouts": 0, "workers": 0,
                      "corpus_files": 0, "crash_files": 0,
                      "first_crash_seconds": None, "error": build_error}
        coverage = {"planned": ledger["planned"], "covered": 0,
                    "uncovered": ledger["planned"], "status": "partial",
                    "pcs": 0, "mapped_locations": 0, "mapped_functions": 0,
                    "function_level_only": 0}
    d1.write(ledger, outdir / "callsites.json")

    # D3 分诊：干净构建重跑 3 次
    if build_error is None:
        rebuilder = _rebuilder(outdir, spec)
    triages, seen = [], set()
    for bin_path in sorted(crash_dir.glob("crash-*.bin")):
        digest = bin_path.stem[len("crash-"):]
        log_path = crash_dir / f"crash-{digest}.log"
        record = d3.triage({"input_sha256": digest,
                            "log_path": str(log_path) if log_path.exists() else None},
                           crash_dir, binary=Path(build["binary"]),
                           rebuilder=rebuilder, repeats=3,
                           isolation=isolation,
                           require_isolation=require_isolation)
        if record["stack_hash"] in seen:
            continue
        seen.add(record["stack_hash"])
        triages.append(record)
    d3.write(triages, outdir / "triage.json")

    # D3.5 简化复核
    reviews = [r.data for r in agents.run_reviews(triages, workers=2,
                                                  use_llm=use_llm_review,
                                                  source_root=target) if r.ok]
    review_stats = {
        "mode": ("llm" if use_llm_review and agents.llm_configured()
                 else ("heuristic_fallback" if use_llm_review else "heuristic")),
        "use_llm_review": bool(use_llm_review),
        "llm_reviews": sum(1 for r in reviews if r.get("llm")),
        "llm_fallbacks": sum(1 for r in reviews if r.get("llm_review_failed")),
        "llm_downgraded": sum(1 for r in reviews if r.get("llm_downgraded")),
        "disagreements": sum(1 for r in reviews
                             if r.get("original_verdict") not in (None, r.get("verdict"))),
        "confirmed": sum(1 for r in reviews if r.get("verdict") == "confirmed"),
    }
    (outdir / "reviews.json").write_text(
        json.dumps(reviews, ensure_ascii=False, indent=2) + "\n")

    # D4 报告
    rep = d4.build(prof, ledger, triages, fuzz_stats, reviews)
    d4.write(rep, outdir)

    # 台账
    db_file = Path(db_path) if db_path else outdir / "campaign.db"
    conn = store.connect(db_file)
    binaries = []
    if build.get("binary") and build.get("sha256"):
        meta = d0.elf_meta(Path(build["binary"]))
        binaries.append({"path": build["binary"], "sha256": build["sha256"], **meta})
    for b in prof.get("binaries", [])[:5]:
        binaries.append({"path": b["path"], "sha256": b["sha256"],
                         **d0.elf_meta(target / b["path"])})
    coverage_rows = [
        {"stage": row["stage"], "planned": row["planned"],
         "covered": row["covered"], "uncovered": row["uncovered"]}
        for row in rep["analysis_completeness"]
    ]
    store.record(conn, campaign_id, target=str(target), commit="",
                 build_flags=" ".join(build["cmd"]),
                 budget=f"seconds={eff_seconds};workers={eff_workers};max_sites={max_sites}",
                 status="completed" if build_error is None else "build_failed",
                 created_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                 binaries=binaries, sites=ledger["sites"], triages=triages,
                 coverage_rows=coverage_rows, reviews=reviews)
    db_summary = store.summary(conn, campaign_id)
    conn.close()

    summary = {
        "campaign": campaign_id,
        "description_used": bool(description.strip()),
        "description_seeds": len(desc_seeds),
        "seeds_by_origin": origin_counts,
        "target": str(target),
        "strategy": strategy,
        "seconds": eff_seconds,
        "max_sites": max_sites,
        "workers": eff_workers,
        "target_yaml": (yaml_spec or {}).get("path"),
        "execution_isolation": iso_info,
        "build": {"binary": build.get("binary"), "sha256": build.get("sha256"),
                  "cmd": build.get("cmd", []), "error": build_error},
        "format_hint": hint,
        "hypotheses": len(hypotheses),
        "dictionary_tokens": len(dict_tokens),
        "analysis": {
            # 只按实际结果标注：全部 LLM 调用失败时不得自报 llm
            "mode": ("heuristic" if not use_llm
                     else ("llm" if any(h.get("llm") for h in hypotheses)
                           else ("llm_fallback" if agents.llm_configured()
                                 else "llm_fallback_no_key"))),
            "llm_status": agents.llm_status() if use_llm else "disabled",
            "llm_hypotheses": sum(1 for h in hypotheses if h.get("llm")),
            "hypotheses": len(hypotheses),
            # token 用量台账：只有次数/耗时/计数，没有 key 或 prompt 原文
            "llm_usage": analysis_usage,
            "review": review_stats,
        },
        "analysis_failures": failed,
        "risk_stats": rep["risk_stats"],
        "coverage": coverage,
        "fuzz": fuzz_stats,
        "negative_result": not triages,
        "elapsed_seconds": round(time.time() - started, 2),
        "db": db_summary,
        "paths": {"target": str(outdir / "target.json"),
                  "callsites": str(outdir / "callsites.json"),
                  "hypotheses": str(outdir / "hypotheses.json"),
                  "reviews": str(outdir / "reviews.json"),
                  "triage": str(outdir / "triage.json"),
                  "report_json": str(outdir / "report.json"),
                  "report_md": str(outdir / "report.md"),
                  "crashes": str(crash_dir)},
    }
    (outdir / "campaign.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return summary


def evaluate(target: Path, outdir: Path, *, seconds: float = 5.0, max_sites: int = 8,
             workers: int = 4, isolation: str = "auto",
             require_isolation: bool = False) -> dict:
    """D5：ranked vs random 的覆盖率 / confirmed / 首次崩溃耗时对照。"""
    outdir = Path(outdir).resolve()
    runs = {}
    for strategy in ("ranked", "random"):
        summary = run(target, outdir / f"eval-{strategy}", seconds=seconds,
                      max_sites=max_sites, strategy=strategy, workers=workers,
                      isolation=isolation, require_isolation=require_isolation)
        runs[strategy] = {
            "coverage": f"{summary['coverage']['covered']}/{summary['coverage']['planned']}",
            "covered": summary["coverage"]["covered"],
            "planned": summary["coverage"]["planned"],
            "confirmed": summary["risk_stats"]["confirmed"],
            "weakened": summary["risk_stats"]["weakened"],
            "crashes": summary["risk_stats"]["crashes"],
            "execs": summary["fuzz"]["execs"],
            "first_crash_seconds": summary["fuzz"]["first_crash_seconds"],
            "negative_result": summary["negative_result"],
        }
    payload = {"target": str(Path(target).resolve()), "seconds": seconds,
               "max_sites": max_sites, "workers": workers, "runs": runs}
    (outdir / "eval.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    lines = ["# D5：ranked vs random 调用点顺序对照", "",
             "| 策略 | 覆盖率 | confirmed | weakened | 崩溃 | execs | 首次崩溃(s) |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for name, row in runs.items():
        first = "-" if row["first_crash_seconds"] is None else f"{row['first_crash_seconds']:.2f}"
        lines.append(f"| {name} | {row['coverage']} | {row['confirmed']} | "
                     f"{row['weakened']} | {row['crashes']} | {row['execs']} | {first} |")
    lines += ["", "> 负结果保留：未命中的策略不做删除或改写。"]
    (outdir / "eval.md").write_text("\n".join(lines) + "\n")
    return payload


def ab_seeds(target: Path, outdir: Path, *, seconds: float = 20.0,
             attempts: int = 3, max_sites: int = 8, isolation: str = "auto",
             require_isolation: bool = False) -> dict:
    """Agent 种子 vs 纯 fuzz：首次崩溃的执行数与耗时。"""
    target = Path(target).resolve()
    outdir = Path(outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    prof = d0.scan(target)
    ledger = d1.scan(target)
    sites = ledger["sites"][:max_sites]
    hint = prof["formats"][0] if prof.get("formats") else "unknown"
    agent_seeds = _unique_seeds([b'{"a":1}', b"{}", b"[]", b'"x"']
                                + agents.propose_seeds(sites[0] if sites else {}, target, hint))
    pure_seeds = [b'{"a":1}', b"{}", b"[]", b'"x"']
    spec = detect_build(target, prof)
    build = covfuzz.build(workdir=outdir / "build", **spec)

    results = {}
    for name, seeds in (("pure", pure_seeds), ("agent", agent_seeds)):
        rows = []
        for attempt in range(attempts):
            rows.append(covfuzz.probe_first_crash(
                build["binary"], seeds, outdir / f"{name}-{attempt}",
                rng_seed=attempt + 1, timeout=2.0, max_execs=2000, fmt=hint,
                isolation=isolation, require_isolation=require_isolation))
        crashes = [r for r in rows if r["crash"]]
        results[name] = {
            "seeds": len(seeds),
            "attempts": attempts,
            "crash_runs": len(crashes),
            "execs_avg": round(sum(r["execs"] for r in crashes) / len(crashes), 2) if crashes else None,
            "seconds_avg": round(sum(r["seconds"] for r in crashes) / len(crashes), 3) if crashes else None,
            "execs_to_first_crash": [r["execs"] for r in crashes],
            "seconds_to_first_crash": [r["seconds"] for r in crashes],
        }
    payload = {"target": str(target), "seconds": seconds,
               "attempts": attempts, "pure": results["pure"], "agent": results["agent"]}
    pure, agent = results["pure"], results["agent"]
    if pure["execs_avg"] is None or agent["execs_avg"] is None:
        payload["conclusion"] = "至少一组未在预算内触发崩溃，按负结果保留"
    else:
        diff_execs = pure["execs_avg"] - agent["execs_avg"]
        diff_seconds = abs((pure["seconds_avg"] or 0) - (agent["seconds_avg"] or 0))
        # 首次崩溃在个位数执行内时，差异主要由进程启动抖动决定，不构成优势
        if abs(diff_execs) <= 5 or diff_seconds <= 0.05:
            payload["conclusion"] = ("该目标上无显著优势（首次崩溃延迟过短，"
                                     "执行数差异在测量噪声内），如实保留")
        elif diff_execs > 0:
            payload["conclusion"] = ("Agent 种子执行数更少，但样本量小，需更多目标复核")
        else:
            payload["conclusion"] = ("Agent 种子未带来优势（纯 fuzz 首次崩溃更早），"
                                     "按负结果保留")
        payload["diff"] = {"execs": diff_execs, "seconds": round(diff_seconds, 3)}
    (outdir / "ab.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return payload
