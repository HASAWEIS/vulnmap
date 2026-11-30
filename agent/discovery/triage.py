"""D3：崩溃分诊（去重、根因、复现、结论）。

- 解析 ASAN type / READ|WRITE of size N / 第一条非 interceptor 帧的 file:line
- 确认门禁：有效诊断（非 unknown/allocator/OOM，根因帧有效，READ/WRITE 或 UB）
  + 干净构建，缺一不可
- stack_hash = sha1(type|function|file:line)[:16]
- 干净构建重跑 3 次
- verdict：写 + 3/3 = confirmed；读/UB + 3/3 = weakened；0/3 = excluded；
  不稳定 = needs_human；干净构建失败/复用旧构建 = needs_human
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from . import isolation as isol

ASAN_TYPE = re.compile(r"ERROR: (?:AddressSanitizer|LeakSanitizer): ([\w-]+)")
UB_TYPE = re.compile(r"runtime error: (.+)")
RW = re.compile(r"\b(READ|WRITE) of size (\d+)")
FRAME = re.compile(r"#(\d+)\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+(\S+):(\d+)(?::\d+)?\s*$", re.M)
SUMMARY = re.compile(r"SUMMARY: \w+Sanitizer: ([\w-]+) (\S+) (\S+):(\d+)")
SKIP_FUNC = re.compile(r"(__interceptor|__asan|__ubsan|sanitizer|asan_|ubsan_)", re.I)
SKIP_PATH = re.compile(r"(libsanitizer|/sanitizer/|asan_interceptors|compiler-rt"
                       r"|^/usr/include/|^\.\./)", re.I)
# 这些不是可利用缺陷诊断：未知类型、分配失败/OOM
INVALID_TYPES = {"", "unknown", "allocator", "out-of-memory"}


def valid_diagnostic(parsed: dict) -> bool:
    """确认门禁：必须有可识别的缺陷类型、有效根因帧与读写语义。"""
    if parsed.get("crash_type") in INVALID_TYPES:
        return False
    if parsed.get("function") in (None, "", "?") or parsed.get("file") in (None, "", "?"):
        return False
    if int(parsed.get("line") or 0) <= 0:
        return False
    if parsed.get("access") in ("READ", "WRITE"):
        return True
    return parsed.get("crash_type") == "undefined-behavior"


def parse_log(log: str) -> dict:
    crash_type = "unknown"
    m = ASAN_TYPE.search(log) or SUMMARY.search(log)
    if m:
        crash_type = m.group(1)
    elif "runtime error:" in log:
        crash_type = "undefined-behavior"
    rw = RW.search(log)
    access = rw.group(1) if rw else None
    access_size = int(rw.group(2)) if rw else None

    frames = []
    for idx, fn, path, line in FRAME.findall(log):
        if SKIP_FUNC.search(fn) or SKIP_PATH.search(path):
            continue
        frames.append({"index": int(idx), "function": fn.strip(),
                       "file": path.strip(), "line": int(line)})
    first = frames[0] if frames else {"function": "?", "file": "?", "line": 0}
    return {
        "crash_type": crash_type,
        "access": access,
        "access_size": access_size,
        "function": first["function"],
        "file": first["file"],
        "line": first["line"],
        "frames": frames[:6],
    }


def stack_hash(parsed: dict) -> str:
    key = f"{parsed['crash_type']}|{parsed['function']}|{parsed['file']}:{parsed['line']}"
    return hashlib.sha1(key.encode()).hexdigest()[:16]


def signature(parsed: dict) -> tuple:
    return (parsed["crash_type"], parsed["function"], parsed["file"], parsed["line"])


def _run_once(binary: Path, data: bytes, timeout: float = 5.0,
              isolation: str = "auto", require_isolation: bool = False) -> str:
    fd, path = tempfile.mkstemp(prefix="triage-", suffix=".bin")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = ("detect_leaks=0:abort_on_error=1:symbolize=1:"
                                "allocator_may_return_null=1")
        iso = isol.resolve(isolation, require=require_isolation)
        proc = subprocess.run(isol.prefix_for(iso, Path(path).parent)
                              + [str(binary), path],
                              capture_output=True, timeout=timeout, env=env,
                              preexec_fn=isol.preexec(iso, timeout))
        return (proc.stdout + proc.stderr).decode("utf-8", errors="ignore")
    except subprocess.TimeoutExpired:
        return "__timeout__"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def reproduce(binary: Path, data: bytes, expected: dict, repeats: int = 3,
              timeout: float = 5.0, isolation: str = "auto",
              require_isolation: bool = False) -> dict:
    """同一二进制重跑 repeats 次，按签名（type|function|file:line）判同源。

    期望签名或任一次运行的诊断无效，都不计为命中；避免“空日志签名相同”被算作复现。
    """
    want = signature(expected)
    runs = []
    expected_valid = valid_diagnostic(expected)
    for _ in range(repeats):
        if not expected_valid:
            runs.append({"hit": False, "reason": "invalid_expected_diagnostic"})
            continue
        log = _run_once(binary, data, timeout, isolation, require_isolation)
        if log == "__timeout__":
            runs.append({"hit": False, "reason": "timeout"})
            continue
        parsed = parse_log(log)
        hit = valid_diagnostic(parsed) and signature(parsed) == want
        runs.append({"hit": hit, "signature": "|".join(map(str, signature(parsed))),
                     "diagnostic_valid": valid_diagnostic(parsed)})
    hits = sum(1 for r in runs if r["hit"])
    return {"reproduced": hits, "repeats": repeats, "runs": runs}


def triage(crash: dict, crash_dir: Path, binary: Path | None = None,
           rebuilder=None, repeats: int = 3, timeout: float = 5.0,
           isolation: str = "auto", require_isolation: bool = False) -> dict:
    """crash: {input_sha256, log_path|log, ...}；rebuilder() 返回干净构建的二进制。"""
    crash_dir = Path(crash_dir)
    log = crash.get("log") or ""
    log_path = crash.get("log_path")
    if not log and log_path and Path(log_path).exists():
        log = Path(log_path).read_text(errors="ignore")
    parsed = parse_log(log)
    digest = crash.get("input_sha256") or ""
    base = {
        "repeats": repeats,
        "build_clean": False,
        "diagnostic_valid": False,
        "stack_hash": stack_hash(parsed),
        "log_path": str(log_path) if log_path else None,
        **parsed,
    }
    if not valid_diagnostic(parsed):
        return {"verdict": "needs_human", "reason": "invalid_diagnostic",
                "reproduced": 0, **base}

    input_path = crash_dir / f"crash-{digest}.bin"
    data = crash.get("input")
    if data is None:
        if not input_path.exists():
            return {"verdict": "needs_human", "reason": "input_missing",
                    "reproduced": 0, **base}
        data = input_path.read_bytes()

    run_binary = Path(binary) if binary else None
    build_clean = False
    if rebuilder is not None:
        try:
            run_binary = Path(rebuilder())
            build_clean = True
        except Exception as exc:  # noqa: BLE001 - 干净构建失败必须显式失败
            return {"verdict": "needs_human", "reason": "clean_build_failed",
                    "reproduced": 0, "build_clean": False,
                    "build_error": f"{type(exc).__name__}: {exc}",
                    "diagnostic_valid": True,
                    **{k: v for k, v in base.items()
                       if k not in ("build_clean", "diagnostic_valid")}}
    if run_binary is None or not run_binary.exists():
        return {"verdict": "needs_human", "reason": "binary_missing",
                "reproduced": 0, "build_clean": build_clean,
                "diagnostic_valid": True,
                **{k: v for k, v in base.items()
                   if k not in ("build_clean", "diagnostic_valid")}}

    result = reproduce(run_binary, data, parsed, repeats, timeout,
                       isolation, require_isolation)
    hits = result["reproduced"]
    if hits == 0:
        verdict, reason = "excluded", "not_reproducible"
    elif not build_clean:
        # 复用旧构建只能作为线索，不能确认
        verdict, reason = "needs_human", "clean_build_unavailable"
    elif parsed["access"] == "WRITE" and hits == repeats:
        verdict, reason = "confirmed", "heap_write_reproducible"
    elif hits == repeats:
        verdict, reason = "weakened", "read_or_ub_reproducible"
    else:
        verdict, reason = "needs_human", f"flaky_{hits}/{repeats}"

    return {
        "verdict": verdict,
        "reason": reason,
        "reproduced": hits,
        "repeats": repeats,
        "runs": result["runs"],
        "build_clean": build_clean,
        "diagnostic_valid": True,
        "input_sha256": digest or hashlib.sha256(data).hexdigest()[:16],
        "stack_hash": stack_hash(parsed),
        "log_path": str(log_path) if log_path else None,
        **parsed,
    }


def write(records: list[dict], out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(records, ensure_ascii=False, indent=2) + "\n")
    return out
