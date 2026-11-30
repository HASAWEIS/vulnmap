"""D1.5 分析 Agent（只指路）与 D3.5 简化复核 Agent。

边界：
- 分析 Agent 只读源码、不执行目标、只产假设；verdict 由 Triage/Review 判定；
- LLM 可选：prompt 只给 site 元数据 + 30 行源码窗口 + 可达性；要求 JSON；
  citations 必须能在源码中解析，否则整条假设丢弃并回退 heuristic；
  超时/无 key 一律回退，不影响整批；
- 复核 Agent 单次判断，不做多轮辩论，不做二次利用/堆布局。
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
import threading
import time
import urllib.request
import zlib
from dataclasses import dataclass, field
from pathlib import Path

WINDOW_LINES = 30
LLM_TIMEOUT = 30.0
LLM_RETRIES = 1            # 额外重试次数（总尝试 = 1 + retries）
LLM_RATE_LIMIT = 0.0       # 两次请求之间的最小间隔（秒），0=不限速
_RATE_LOCK = threading.Lock()
_RATE_STATE = {"last": 0.0}


@dataclass
class Task:
    task_id: str
    kind: str
    payload: dict


@dataclass
class Result:
    task_id: str
    ok: bool
    data: dict = field(default_factory=dict)
    error: str = ""
    seconds: float = 0.0


def run_pool(tasks: list[Task], handler, workers: int = 4, timeout: float = 60.0) -> list[Result]:
    """每任务一个 tempfile.mkdtemp 工作目录；线程池并发；单任务失败不影响整批。"""
    out: list[Result] = []

    def wrapped(task: Task) -> Result:
        started = time.time()
        work = Path(tempfile.mkdtemp(prefix=f"agent-{task.task_id}-"))
        try:
            data = handler(task, work)
            return Result(task.task_id, True, data, "", round(time.time() - started, 3))
        except Exception as exc:  # noqa: BLE001 - 单任务隔离
            return Result(task.task_id, False, {}, f"{type(exc).__name__}: {exc}",
                          round(time.time() - started, 3))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    if not tasks:
        return out
    with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(wrapped, t): t for t in tasks}
        try:
            for fut in cf.as_completed(futures, timeout=timeout + 10):
                task = futures[fut]
                try:
                    out.append(fut.result(timeout=timeout))
                except Exception as exc:  # noqa: BLE001
                    out.append(Result(task.task_id, False, {}, f"timeout: {exc}", timeout))
        except cf.TimeoutError:
            # 整批超时：已完成的保留，未完成的记失败，不拖垮调用方
            seen = {r.task_id for r in out}
            for fut, task in futures.items():
                if task.task_id in seen:
                    continue
                if fut.done():
                    try:
                        out.append(fut.result(timeout=0))
                        continue
                    except Exception as exc:  # noqa: BLE001
                        out.append(Result(task.task_id, False, {}, str(exc), timeout))
                        continue
                out.append(Result(task.task_id, False, {}, "timeout", timeout))
    return out


# ---------------------------------------------------------------- LLM（调用点分析默认模式）
def llm_disabled() -> bool:
    return (os.environ.get("DISCOVERY_LLM_DISABLED") == "1"
            or os.environ.get("VULNMAP_DISABLE_LLM") == "1")


def _llm_base() -> str:
    raw = (os.environ.get("DISCOVERY_LLM_BASE_URL")
           or os.environ.get("LLM_BASE_URL")
           or os.environ.get("BDVE_LLM_ENDPOINT")
           or "https://api.deepseek.com/v1")
    suffix = "/chat/completions"
    if raw.endswith(suffix):
        raw = raw[:-len(suffix)]
    return raw.rstrip("/")


def _llm_config() -> dict | None:
    if llm_disabled():
        return None
    key = (os.environ.get("DISCOVERY_LLM_API_KEY")
           or os.environ.get("BDVE_LLM_API_KEY")
           or os.environ.get("DEEPSEEK_API_KEY")
           or os.environ.get("LLM_API_KEY")
           or os.environ.get("OPENAI_API_KEY") or "").strip()
    if not key:
        return None
    return {
        "key": key,
        "base": _llm_base(),
        "model": (os.environ.get("DISCOVERY_LLM_MODEL")
                  or os.environ.get("BDVE_LLM_MODEL")
                  or os.environ.get("LLM_MODEL")
                  or "deepseek-chat"),
    }


def llm_configured() -> bool:
    return _llm_config() is not None


def llm_status() -> str:
    if llm_disabled():
        return "disabled"
    return "ready" if _llm_config() is not None else "no_key"


def llm_model() -> str | None:
    """当前模型名（非密钥，可安全记录）；未配置时返回 None。"""
    cfg = _llm_config()
    return cfg["model"] if cfg else None


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return max(minimum, int(raw))
    except (TypeError, ValueError):
        return default


def llm_timeout() -> float:
    return _env_float("DISCOVERY_LLM_TIMEOUT", LLM_TIMEOUT, 0.1)


def llm_retries() -> int:
    return _env_int("DISCOVERY_LLM_RETRIES", LLM_RETRIES, 0)


def llm_rate_limit() -> float:
    return _env_float("DISCOVERY_LLM_RATE_LIMIT", LLM_RATE_LIMIT, 0.0)


def _rate_limit_wait() -> float:
    """可选全局限速：两次 LLM 请求至少间隔 DISCOVERY_LLM_RATE_LIMIT 秒。"""
    interval = llm_rate_limit()
    if interval <= 0:
        return 0.0
    with _RATE_LOCK:
        now = time.monotonic()
        wait = _RATE_STATE["last"] + interval - now
        if wait > 0:
            time.sleep(wait)
        _RATE_STATE["last"] = time.monotonic()
        return round(max(0.0, wait), 3)


# ---------------------------------------------------------------- 用量台账（不含 key/prompt）
# 只允许这些 token 计数字段进入记录；key、header、prompt 原文一律不落盘。
USAGE_TOKEN_FIELDS = ("prompt_tokens", "completion_tokens", "total_tokens",
                      "prompt_cache_hit_tokens", "prompt_cache_miss_tokens",
                      "reasoning_tokens")

_USAGE_LOCK = threading.Lock()
_USAGE_LOG: list[dict] = []


def _usage_of(payload: dict) -> dict:
    """只记录 token 计数；任何 header/密钥都不进记录。"""
    usage = payload.get("usage") if isinstance(payload, dict) else None
    if not isinstance(usage, dict):
        return {}
    out = {}
    for key in USAGE_TOKEN_FIELDS:
        value = usage.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            out[key] = value
    return out


def record_usage(*, kind: str, ok: bool, attempts: int,
                 usage: dict | None = None, seconds: float = 0.0,
                 error: str | None = None) -> dict:
    """记一条 LLM 调用用量：只有次数/耗时/错误类别/token 计数。

    约束：不记录 API key、Authorization header、prompt 原文。
    error 只接受调用方给的固定类别字符串（如 "llm_call_failed"），
    不把异常文本传进来——异常里可能带 URL/请求上下文。
    """
    entry = {
        "kind": str(kind),
        "ok": bool(ok),
        "attempts": max(0, int(attempts)),
        "seconds": round(float(seconds), 3),
        "usage": {k: int(v) for k, v in (usage or {}).items()
                  if k in USAGE_TOKEN_FIELDS
                  and isinstance(v, int) and not isinstance(v, bool) and v >= 0},
    }
    if error:
        entry["error"] = str(error)
    with _USAGE_LOCK:
        _USAGE_LOG.append(entry)
    return {"kind": entry["kind"], "ok": entry["ok"],
            "attempts": entry["attempts"], "usage": dict(entry["usage"])}


def usage_log() -> list[dict]:
    """返回用量记录副本（调用方改不到内部状态）。"""
    with _USAGE_LOCK:
        return [dict(entry, usage=dict(entry.get("usage") or {}))
                for entry in _USAGE_LOG]


def usage_reset() -> None:
    with _USAGE_LOCK:
        _USAGE_LOG.clear()


def _empty_usage_totals() -> dict:
    totals: dict = {"calls": 0, "ok": 0, "failed": 0, "attempts": 0,
                    "seconds": 0.0}
    for field in USAGE_TOKEN_FIELDS:
        totals[field] = 0
    return totals


def usage_totals() -> dict:
    """聚合用量：调用数/成功数/失败数/尝试数/耗时/token 合计。

    total_tokens 缺失时用 prompt+completion 补齐，不臆造其他字段。
    """
    totals = _empty_usage_totals()
    for entry in usage_log():
        totals["calls"] += 1
        totals["ok" if entry.get("ok") else "failed"] += 1
        totals["attempts"] += int(entry.get("attempts") or 0)
        totals["seconds"] = round(totals["seconds"] + float(entry.get("seconds") or 0.0), 3)
        for field, value in (entry.get("usage") or {}).items():
            if field in USAGE_TOKEN_FIELDS:
                totals[field] += int(value)
    if totals["total_tokens"] == 0:
        summed = totals["prompt_tokens"] + totals["completion_tokens"]
        if summed:
            totals["total_tokens"] = summed
    return totals


def usage_delta(before: dict, after: dict) -> dict:
    """两次 usage_totals() 之间的增量；用于单次 campaign 的净用量。"""
    out = {}
    for key, value in (after or {}).items():
        old = (before or {}).get(key, 0) if isinstance(before, dict) else 0
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = round(float(value) - float(old or 0), 3) if isinstance(value, float) \
                else int(value) - int(old or 0)
    return out


def validate_citations(citations, source_root: Path) -> bool:
    """公开入口：假设引用必须能解析到 source_root 内的真实 file:line。"""
    return _citations_valid(citations, source_root)


def _llm_post(prompt: str, cfg: dict, timeout: float) -> dict:
    """单次 POST；返回解析后的 JSON（含 _usage），失败抛异常由调用方重试。"""
    payload = {
        "model": cfg["model"],
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.0,
        "max_tokens": 700,
        "response_format": {"type": "json_object"},
    }
    # 推理型模型默认先想再答，容易把 max_tokens 耗在 reasoning_content 上；
    # 默认关闭思考链，保证拿到的 content 是 JSON。
    if os.environ.get("DISCOVERY_LLM_THINKING") != "1":
        payload["thinking"] = {"type": "disabled"}
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        cfg["base"] + "/chat/completions", data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {cfg['key']}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="ignore"))
    content = raw["choices"][0]["message"]["content"]
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("LLM content is not a JSON object")
    usage = _usage_of(raw)
    if usage:
        data["_usage"] = usage
    return data


def _llm_json(prompt: str, timeout: float | None = None, *,
              kind: str = "llm") -> dict | None:
    """调一次 chat/completions 并返回 JSON；带可配置超时/重试/限速。

    失败（网络、超时、非 JSON）按 DISCOVERY_LLM_RETRIES 重试；
    全部失败返回 None，由调用方回退规则实现。
    返回的字典可能带 "_usage"（prompt/completion tokens）；
    密钥只出现在请求头里，任何返回值/异常文本都不含 key。
    每次调用都进用量台账（kind/attempts/tokens/耗时），但不记 key 与 prompt。
    """
    cfg = _llm_config()
    if not cfg:
        return None
    timeout = llm_timeout() if timeout is None else float(timeout)
    attempts = 1 + llm_retries()
    started = time.monotonic()
    for attempt in range(1, attempts + 1):
        waited = _rate_limit_wait()
        try:
            data = _llm_post(prompt, cfg, timeout)
            data["_attempts"] = attempt
            if waited:
                data["_rate_limited_seconds"] = waited
            record_usage(kind=kind, ok=True, attempts=attempt,
                         usage=data.get("_usage"),
                         seconds=time.monotonic() - started)
            return data
        except Exception:  # noqa: BLE001 - 网络/解析失败都走回退
            # 异常文本不落盘、不外传：避免任何形式的 header/key 泄漏
            continue
    record_usage(kind=kind, ok=False, attempts=attempts,
                 seconds=time.monotonic() - started,
                 error="llm_call_failed")
    return None


def _window(root: Path, rel: str, line: int) -> str:
    text = (Path(root) / rel).read_text(errors="ignore").splitlines()
    idx = max(0, int(line) - 1)
    start = max(0, idx - WINDOW_LINES // 2)
    return "\n".join(text[start:start + WINDOW_LINES])


def _citations_valid(citations, root: Path) -> bool:
    if not isinstance(citations, list) or not citations:
        return False
    root = Path(root).resolve()
    for cite in citations:
        if not isinstance(cite, str):
            return False
        m = re.fullmatch(r"(.+):(\d+)", cite.strip())
        if not m:
            return False
        rel, line = m.group(1), int(m.group(2))
        path = (root / rel).resolve()
        if root not in path.parents and path != root:
            return False
        if not path.is_file():
            return False
        total = len(path.read_text(errors="ignore").splitlines())
        if not 1 <= line <= total:
            return False
    return True


def heuristic_analyze(site: dict, source_root: Path) -> dict:
    """无 LLM 的确定性分析：读窗口，产出可被 fuzz 检验的假设。"""
    root = Path(source_root)
    rel = site.get("file", "")
    line = int(site.get("line", 1))
    window = _window(root, rel, line)
    controlled = bool(site.get("controlled"))
    reachable = bool(site.get("reachable"))
    callee = site.get("callee", "?")
    category = site.get("category", "?")
    args = site.get("args", "")
    if category == "copy":
        hypothesis = (f"{callee} 的长度参数可能来自输入（args={args}），"
                      f"{'且调用点从 main 可达' if reachable else '当前近似调用图不可达'}；"
                      "需要用超长/边界输入验证目标缓冲区是否按输入长度分配。")
    elif category == "format":
        hypothesis = (f"{callee} 的格式串/长度语义可能被输入影响（args={args}），"
                      "需要验证截断返回值是否被误用、或输出缓冲不足。")
    elif category == "input":
        hypothesis = (f"{callee} 读取长度与输入边界（args={args}）可能不一致，"
                      "需要验证短读/超大长度分支。")
    else:
        hypothesis = (f"{callee} 的分配大小可能由输入长度驱动（args={args}），"
                      "需要验证分配-使用之间的长度不一致。")
    return {
        "site_id": site.get("id") or f"{rel}:{line}:{callee}",
        "function": site.get("function", "?"),
        "file": rel,
        "line": line,
        "callee": callee,
        "hypothesis": hypothesis,
        "confidence": 0.65 if (controlled and reachable) else 0.35,
        "citations": [f"{rel}:{line}"],
        "window": window,
        "reachable": reachable,
        "controlled": controlled,
        "llm": False,
        "llm_status": llm_status(),
    }


def llm_analyze(site: dict, source_root: Path, timeout: float = LLM_TIMEOUT,
                description: str = "") -> dict | None:
    root = Path(source_root)
    rel = site.get("file", "")
    window = _window(root, rel, int(site.get("line", 1)))
    prompt = json.dumps({
        "task": "只读源码给出可验证的漏洞假设。不要给 verdict，不要给利用步骤。",
        "site": {k: site.get(k) for k in
                 ("id", "function", "file", "line", "callee", "category",
                  "args", "controlled", "reachable", "score")},
        "task_description": (description or "")[:1200],
        "source_window": window,
        "output_schema": {
            "hypothesis": "string",
            "confidence": "0..1",
            "citations": ["file:line"],
        },
        "rules": ["citations 必须是窗口内真实存在的 file:line",
                  "只输出 JSON"],
    }, ensure_ascii=False)
    data = _llm_json(prompt, timeout, kind="analysis")
    if not isinstance(data, dict):
        return None
    usage = data.get("_usage") or {}
    attempts = data.get("_attempts")
    if not _citations_valid(data.get("citations"), root):
        return None
    hypothesis = str(data.get("hypothesis") or "").strip()
    if not hypothesis:
        return None
    try:
        confidence = max(0.0, min(1.0, float(data.get("confidence", 0.5))))
    except (TypeError, ValueError):
        confidence = 0.5
    return {
        "site_id": site.get("id") or f"{rel}:{site.get('line')}:{site.get('callee')}",
        "function": site.get("function", "?"),
        "file": rel,
        "line": int(site.get("line", 1)),
        "callee": site.get("callee", "?"),
        "hypothesis": hypothesis,
        "confidence": confidence,
        "citations": data["citations"],
        "window": window,
        "reachable": bool(site.get("reachable")),
        "controlled": bool(site.get("controlled")),
        "llm": True,
        "llm_status": "ok",
        "llm_usage": usage if isinstance(usage, dict) else {},
        "llm_attempts": attempts,
        "description_used": bool((description or "").strip()),
    }


def analyze_site(site: dict, source_root: Path, use_llm: bool = True,
                 description: str = "") -> dict:
    """调用点分析默认走 LLM；无 key/超时/无配置时回退规则分析。"""
    if use_llm and _llm_config() is not None:
        result = llm_analyze(site, source_root, description=description)
        if result is not None:
            return result
        base = heuristic_analyze(site, source_root)
        base["llm_status"] = "invalid_or_timeout"
        base["description_used"] = bool((description or "").strip())
        return base
    base = heuristic_analyze(site, source_root)
    base["description_used"] = bool((description or "").strip())
    return base


# ---------------------------------------------------------------- 种子
def _png_seed(width: int = 1, height: int = 1, interlace: int = 0) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0,
                                      interlace))
    raw = b""
    for _ in range(height):
        raw += b"\x00" + b"\xff\x00\x00\xff" * width
    idat = chunk(b"IDAT", zlib.compress(raw))
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + chunk(b"IEND", b"")


def _png_palette_seed() -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 3, 0, 0, 0))
    plte = chunk(b"PLTE", b"\x00\x00\x00")
    trns = chunk(b"tRNS", b"\x00")
    idat = chunk(b"IDAT", zlib.compress(b"\x00\x00"))
    return b"\x89PNG\r\n\x1a\n" + ihdr + plte + trns + idat + chunk(b"IEND", b"")


def _png_patch_dims(seed: bytes, width: int, height: int) -> bytes:
    out = bytearray(seed)
    if len(out) >= 24:
        out[16:20] = int(width & 0xFFFFFFFF).to_bytes(4, "big")
        out[20:24] = int(height & 0xFFFFFFFF).to_bytes(4, "big")
    return bytes(out)


def _tiff_seed(pad: int = 4096, count: int = 1, value: int = 0x1A) -> bytes:
    """最小合法 TIFF：一条 StripOffsets 项，数据区从 0x1a 开始。"""
    entry = struct.pack("<HHI4s", 0x0111, 3, count, struct.pack("<I", value))
    out = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 1) + entry + b"\x00" * 4
    out += b"\x00" * (0x1A - len(out)) + b"T" * 64
    if pad > len(out):
        out += b"\x00" * (pad - len(out))
    return out


def _hyp_text(hypothesis: dict | None) -> str:
    if not isinstance(hypothesis, dict):
        return ""
    return " ".join(str(hypothesis.get(k, ""))
                    for k in ("hypothesis", "window")).lower()


def seed_basis(hypothesis: dict | None) -> list[str]:
    """记录假设里实际命中哪些种子策略，供台账核对。"""
    text = _hyp_text(hypothesis)
    keys = ["comment", "array", "length", "size", "count", "offset",
            "width", "height", "interlace", "palette", "trns", "strip",
            "overflow"]
    zh = ["注释", "数组", "长度", "计数", "偏移", "宽", "高", "交错",
          "调色板", "越界"]
    return [k for k in keys if k in text] + [k for k in zh if k in text]


def _dedupe(seeds: list[bytes]) -> list[bytes]:
    seen, out = set(), []
    for data in seeds:
        digest = hashlib.sha256(data).digest()
        if digest not in seen:
            seen.add(digest)
            out.append(data)
    return out


DESCRIPTION_LITERAL = re.compile(r'"([^"\n]{2,32})"')
DESCRIPTION_NUMBER = re.compile(r'\b(\d{1,6})\b')
DESCRIPTION_IDENT = re.compile(r'\b([a-z][a-z0-9_]{3,30})\b')


def description_seeds(description: str, *, format_hint: str = "",
                      limit: int = 12) -> list:
    """从任务描述生成早期种子（描述是任务自带输入，不是答案）。

    抽取三类线索：引号字面量、数字边界、标识符；数字按 N-1/N/N+1 生成
    边界值（文本 + 4 字节小端/大端），因为长度守卫通常就卡在边界上。
    返回 [{data, origin, basis}]，按 sha256 去重，保持出现顺序。
    """
    text = str(description or "")
    if not text.strip():
        return []
    out, seen = [], set()

    def add(data: bytes, origin: str, basis: str) -> None:
        if not data or len(data) > 4096:
            return
        key = hashlib.sha256(data).hexdigest()
        if key in seen:
            return
        seen.add(key)
        out.append({"data": data, "sha256": key, "origin": origin, "basis": basis})

    for lit in DESCRIPTION_LITERAL.findall(text)[:6]:
        add(lit.encode(), "description:literal:%s" % lit, lit)
    for num in DESCRIPTION_NUMBER.findall(text)[:6]:
        n = int(num)
        for delta, tag in ((-1, "N-1"), (0, "N"), (1, "N+1")):
            v = max(0, n + delta)
            add(str(v).encode(), "description:number:text:%d" % v, "%s=%d" % (tag, v))
            add(v.to_bytes(4, "little"), "description:number:le32:%d" % v,
                "%s 小端" % tag)
            add(v.to_bytes(4, "big"), "description:number:be32:%d" % v,
                "%s 大端" % tag)
    for ident in DESCRIPTION_IDENT.findall(text)[:6]:
        add(ident.encode(), "description:ident:%s" % ident, ident)
    return out[:limit]


def propose_seeds(site: dict, source_root: Path | None = None,
                  format_hint: str | None = None,
                  hypothesis: dict | None = None) -> list[bytes]:
    """按目标格式产出结构化种子；假设文本决定追加哪些定向种子。

    种子只写入 fuzz corpus，不直接判漏洞。
    """
    hint = (format_hint or "").lower()
    hay = " ".join(str(site.get(k, "")) for k in
                   ("function", "file", "callee", "args")).lower()
    text = _hyp_text(hypothesis)
    numbers = re.findall(r"\b\d{1,10}\b", text)[:6]
    literals = re.findall(r'"([^"\\\n]{2,24})"', text)[:4]

    def has(*keys: str) -> bool:
        return any(k in text for k in keys)

    if hint == "json" or "json" in hay:
        seeds = [
            b'{"a":"' + b"A" * 512 + b'"}',
            b'{"a":"\\u0000"}',
            b"/*" + b"A" * 256,
            b'{"a":' + b"9" * 64 + b"}",
            b'"\\' + b"A" * 128,
            b'{"a":["x",1,true,null]}',
        ]
        if has("comment", "注释"):
            seeds.append(b"/*" + b"unterminated" * 32)
        if has("array", "数组"):
            seeds.append(b'{"a":[' + b"1," * 128 + b"]}")
        if has("length", "size", "lengthfield", "长度"):
            seeds.append(b'{"a":"' + b"A" * 1024 + b'"}')
        if has("number", "数字") or numbers:
            seeds.append(b'{"a":' + b"9" * 96 + b"}")
        for num in numbers:
            seeds.append(b'{"a":' + num.encode() + b"}")
        for lit in literals:
            seeds.append(b'{"' + lit.encode("utf-8", "ignore") + b'":"' +
                         b"A" * 256 + b'"}')
        return _dedupe(seeds)
    if hint == "tiff" or "tiff" in hay:
        seeds = [_tiff_seed(), _tiff_seed()[:8], _tiff_seed()[:-8]]
        if has("count", "bytecount", "strip", "计数"):
            seeds.append(_tiff_seed(count=0xFFFF))
        if has("offset", "偏移"):
            seeds.append(_tiff_seed(value=0xFFFFFFF0))
        if has("width", "height", "宽", "高"):
            seeds.append(_tiff_seed(count=0x10000, value=0))
        return _dedupe(seeds)
    if hint == "png" or "png" in hay:
        seeds = [
            _png_seed(1, 1),
            _png_seed(1, 1)[:-12],
            b"\x89PNG\r\n\x1a\n" + _png_seed(64, 64)[8:],
            b"\x89PNG\r\n\x1a\n" + b"\xff" * 64,
        ]
        if has("interlace", "progressive", "交错"):
            seeds.append(_png_seed(1, 1, interlace=1))
        if has("palette", "plte", "trns", "调色板"):
            seeds.append(_png_palette_seed())
        if has("width", "height", "dimension", "宽", "高"):
            seeds.append(_png_patch_dims(_png_seed(1, 1), 65536, 65536))
        return _dedupe(seeds)
    seeds = [
        b"FUZZ" + struct.pack("<H", 64) + b"\x01" + b"A" * 64,
        b"FUZZ" + struct.pack("<H", 0xFFFF) + b"\x01" + b"B" * 32,
        b"FUZZ" + struct.pack("<H", 0) + b"\x01",
        b"FUZZ" + struct.pack("<HH", 8, 0xFFFF) + b"C" * 16,
        b"\x00" * 16,
        b"FUZZ" + struct.pack(">I", 0x7FFFFFFF) + b"D" * 16,
    ]
    if has("length", "size", "count", "长度", "计数"):
        seeds.append(b"FUZZ" + struct.pack("<I", 0xFFFFFFF0) + b"\x01" + b"E" * 32)
    if has("comment", "注释"):
        seeds.append(b"/*" + b"A" * 512)
    for num in numbers:
        seeds.append(b"FUZZ" + struct.pack("<I", min(int(num), 0xFFFFFFFF)) +
                     b"\x01" + b"F" * 32)
    return _dedupe(seeds)


def write_seeds(seeds: list[bytes], corpus_dir: Path) -> list[Path]:
    corpus_dir = Path(corpus_dir)
    corpus_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    for data in seeds:
        digest = hashlib.sha256(data).hexdigest()[:16]
        path = corpus_dir / f"seed-{digest}"
        if not path.exists():
            path.write_bytes(data)
        saved.append(path)
    return saved


# ---------------------------------------------------------------- 复核
def heuristic_review(crash: dict, source_root: Path | None = None) -> dict:
    """D3.5：单次复核，输出四类结论 + reason；不做二次利用/堆布局。

    source_root 仅为调用兼容保留，复核只看 triage 结果与栈哈希。
    """
    verdict = crash.get("verdict") or "needs_human"
    access = crash.get("access")
    reproduced = int(crash.get("reproduced") or 0)
    build_clean = crash.get("build_clean")
    if crash.get("diagnostic_valid") is False:
        out = "needs_human"
        reason = "缺陷诊断无效（类型/帧/读写语义缺失），不能确认"
    elif verdict == "excluded" or reproduced == 0:
        out = "excluded"
        reason = "未能在干净构建下复现"
    elif build_clean is not True:
        out = "needs_human"
        reason = "缺少干净构建验证，不能写成 confirmed/weakened"
    elif access == "WRITE" and reproduced >= 3:
        out = "confirmed"
        reason = "写入型越界，干净构建 3/3 复现"
    elif reproduced >= 3 and access in ("READ", None):
        out = "weakened"
        reason = f"{access or 'UB'} 型问题，干净构建 3/3 可复现，不构成写入"
    else:
        out = "needs_human"
        reason = f"复现不稳定（{reproduced}/3）或证据不足"
    return {"candidate": crash.get("stack_hash"),
            "verdict": out,
            "original_verdict": verdict,
            "access": access,
            "reproduced": reproduced,
            "stack_hash": crash.get("stack_hash"),
            # 复核记录必须自带门禁输入，否则审计时无法复原"为什么能确认"
            "build_clean": build_clean,
            "diagnostic_valid": crash.get("diagnostic_valid"),
            "repeats": crash.get("repeats"),
            "root_cause": (f"{crash.get('crash_type')} at "
                           f"{crash.get('function')} {crash.get('file')}:{crash.get('line')}"),
            "reason": reason}


# 结论强度排序：只允许 LLM 往更保守的方向走，不允许越过证据升级
VERDICT_RANK = {"excluded": 0, "needs_human": 1, "weakened": 2, "confirmed": 3}
REVIEW_VERDICTS = set(VERDICT_RANK)


def review_gate(crash: dict) -> tuple[bool, str]:
    """confirmation 硬门禁：干净构建 + 有效诊断 + 至少一次复现，三者缺一不可。

    LLM 复核只能在门禁之内给结论：门禁不放行时，任何"confirmed"都必须被降级。
    """
    # 只认显式 True：字段缺失/None 一律视为诊断未验证（fail-closed）
    if crash.get("diagnostic_valid") is not True:
        return False, "invalid_diagnostic"
    if crash.get("build_clean") is not True:
        return False, "clean_build_unavailable"
    if int(crash.get("reproduced") or 0) <= 0:
        return False, "not_reproduced"
    return True, "gate_open"


def llm_review(crash: dict, source_root: Path | None = None,
               timeout: float | None = None) -> dict | None:
    """D3.5 可选 LLM 复核：只做一次独立判断，不辩论、不给利用步骤。

    返回值是在 heuristic 结论之上的**收紧**版本：
    - 失败（无 key/超时/非 JSON/非法 verdict）返回 None，调用方回退规则复核；
    - LLM 结论强度不得高于 heuristic，且硬门禁（build_clean/diagnostic/reproduced）
      不满足时一律降级，因此不可能把未验证的崩溃提成 confirmed。
    """
    if _llm_config() is None:
        return None
    gate_ok, gate_why = review_gate(crash)
    prompt = json.dumps({
        "task": "复核一条已完成的崩溃分诊结论。只判断证据是否支持该结论，不写利用步骤。",
        "triage": {
            "verdict": crash.get("verdict"),
            "crash_type": crash.get("crash_type"),
            "access": crash.get("access"),
            "access_size": crash.get("access_size"),
            "function": crash.get("function"),
            "file": crash.get("file"),
            "line": crash.get("line"),
            "reproduced": crash.get("reproduced"),
            "repeats": crash.get("repeats"),
            "build_clean": crash.get("build_clean"),
            "diagnostic_valid": crash.get("diagnostic_valid"),
            "stack_hash": crash.get("stack_hash"),
            "root_cause": (f"{crash.get('crash_type')} at {crash.get('function')} "
                           f"{crash.get('file')}:{crash.get('line')}"),
        },
        "gate": {"confirmation_allowed": gate_ok, "reason": gate_why},
        "output_schema": {"verdict": "confirmed|weakened|excluded|needs_human",
                          "reason": "string"},
        "rules": ["verdict 只能取四个枚举值",
                  "confirmation_allowed=false 时不得给 confirmed",
                  "只输出 JSON"],
    }, ensure_ascii=False)
    data = _llm_json(prompt, timeout, kind="review")
    if not isinstance(data, dict):
        return None
    verdict = str(data.get("verdict") or "").strip()
    if verdict not in REVIEW_VERDICTS:
        return None
    reason = str(data.get("reason") or "").strip() or "LLM 复核未给出理由"

    base = heuristic_review(crash, source_root)
    final, note, downgraded = verdict, reason, False
    if not gate_ok:
        # 硬门禁未开：只允许 excluded/needs_human，任何确认类结论都降级
        if VERDICT_RANK[verdict] > VERDICT_RANK["needs_human"]:
            final = "needs_human"
            downgraded = True
            note = f"{reason}（门禁未开：{gate_why}，降级为 needs_human）"
    elif VERDICT_RANK[verdict] > VERDICT_RANK[base["verdict"]]:
        # LLM 想给更强结论 → 不得超过规则复核的上限
        final = base["verdict"]
        downgraded = True
        note = (f"{reason}（LLM 结论 {verdict} 强于证据支持的上限 "
                f"{base['verdict']}，已限制为 {final}）")

    return {
        **base,
        "verdict": final,
        "reason": note,
        "llm": True,
        "llm_status": "ok",
        "llm_verdict": verdict,
        "llm_reason": reason,
        "llm_downgraded": downgraded,
        "llm_gate": gate_why,
        "llm_usage": data.get("_usage") or {},
        "llm_attempts": data.get("_attempts"),
    }


def review_crash(crash: dict, source_root: Path | None = None,
                 use_llm: bool = False, timeout: float | None = None) -> dict:
    """复核入口：默认规则复核；use_llm=True 时先试 LLM，失败严格回退规则。"""
    if use_llm and _llm_config() is not None:
        result = llm_review(crash, source_root, timeout)
        if result is not None:
            return result
        base = heuristic_review(crash, source_root)
        base["llm_status"] = "invalid_or_timeout"
        base["llm_review_failed"] = True
        return base
    base = heuristic_review(crash, source_root)
    base["llm_status"] = llm_status() if use_llm else "disabled"
    return base


def run_analysis(sites: list[dict], source_root: Path, workers: int = 4,
                 timeout: float = 60.0, use_llm: bool = True,
                 description: str = "") -> list[Result]:
    tasks = [Task(str(i), "analyze", s) for i, s in enumerate(sites)]
    return run_pool(tasks, lambda t, _w: analyze_site(t.payload, source_root, use_llm,
                                                        description=description),
                    workers, timeout)


def run_reviews(crashes: list[dict], workers: int = 2, timeout: float = 30.0,
                use_llm: bool = False,
                source_root: Path | None = None) -> list[Result]:
    """默认规则复核（use_llm=False 与旧行为一致）；use_llm=True 时单次 LLM 复核。"""
    tasks = [Task(f"r{i}", "review", c) for i, c in enumerate(crashes)]
    return run_pool(tasks,
                    lambda t, _w: review_crash(t.payload, source_root,
                                               use_llm=use_llm),
                    workers, timeout)

