"""D2：覆盖率引导的并行 fuzz（GCC trace-pc + ASAN）。

构建契约：
  gcc -c -O1 cov_rt.c -o cov_rt.o                       # 必须单独编译，否则回调自递归
  gcc -g -O1 -no-pie -fsanitize=address \
      -fsanitize-coverage=trace-pc,trace-cmp -I. target.c harness.c cov_rt.o \
      -o fuzz_target

trace-cmp 让目标里的比较操作数落进 COV_CMP（cov_rt.c 提供 cmp1/2/4/8、
const_cmp1/2/4/8 与 trace_switch 回调），变异器据此把真实常量/边界值
抽成字典；源码窗口抽取的字符串/数字是字典的另一个来源。

运行契约：
  - 每个目标一个最小 harness：main 读文件后调用 target_api(buf, len)；
  - 输入上限 64KB，单次超时 2s，Popen.wait(timeout) + kill；
  - 64K bitmap 做语料反馈，PC 数组写 COV_PCS 供 addr2line；
  - 崩溃保存 input + log 并停止该 worker；
  - multiprocessing 并行，每 worker 独立工作目录。
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import zlib
from pathlib import Path

from . import isolation as isol

MAX_INPUT = 64 << 10
MAX_CORPUS = 300
DEFAULT_TIMEOUT = 2.0
BITMAP_BYTES = 1 << 16

COV_RT_C = r"""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <signal.h>

static unsigned char cov_map[1 << 16];
static uintptr_t cov_pcs[1 << 15];
static int cov_npcs;
static volatile sig_atomic_t cov_dumping;

/* 比较操作数表：供变异器把真实常量/边界值抽成字典（P2）。
   容量有上限，满了直接丢弃后续记录，避免无界增长拖慢目标。 */
#define COV_CMP_MAX 512
struct cov_cmp_rec { uint64_t a, b; unsigned char size; unsigned char is_const; };
static struct cov_cmp_rec cov_cmps[COV_CMP_MAX];
static int cov_ncmps;

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_pc(void) {
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    cov_map[(pc >> 4) & 0xffff] = 1;
    if (cov_npcs < (int)(sizeof(cov_pcs) / sizeof(cov_pcs[0])))
        cov_pcs[cov_npcs++] = pc;
}

__attribute__((no_sanitize_address))
static void cov_record_cmp(uint64_t a, uint64_t b, unsigned size, unsigned is_const) {
    if (cov_ncmps >= COV_CMP_MAX) return;
    cov_cmps[cov_ncmps].a = a;
    cov_cmps[cov_ncmps].b = b;
    cov_cmps[cov_ncmps].size = (unsigned char)size;
    cov_cmps[cov_ncmps].is_const = (unsigned char)(is_const ? 1 : 0);
    cov_ncmps++;
}

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { cov_record_cmp(a, b, 1, 0); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { cov_record_cmp(a, b, 2, 0); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { cov_record_cmp(a, b, 4, 0); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { cov_record_cmp(a, b, 8, 0); }

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { cov_record_cmp(a, b, 1, 1); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { cov_record_cmp(a, b, 2, 1); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { cov_record_cmp(a, b, 4, 1); }
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { cov_record_cmp(a, b, 8, 1); }

/* GCC 对 float/double 比较发射 cmpf/cmpd（含 const 变体）。 */
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmpf(float a, float b) {
    uint32_t x, y;
    memcpy(&x, &a, sizeof(x));
    memcpy(&y, &b, sizeof(y));
    cov_record_cmp(x, y, 4, 0);
}

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_cmpd(double a, double b) {
    uint64_t x, y;
    memcpy(&x, &a, sizeof(x));
    memcpy(&y, &b, sizeof(y));
    cov_record_cmp(x, y, 8, 0);
}

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmpf(float a, float b) {
    uint32_t x, y;
    memcpy(&x, &a, sizeof(x));
    memcpy(&y, &b, sizeof(y));
    cov_record_cmp(x, y, 4, 1);
}

__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_const_cmpd(double a, double b) {
    uint64_t x, y;
    memcpy(&x, &a, sizeof(x));
    memcpy(&y, &b, sizeof(y));
    cov_record_cmp(x, y, 8, 1);
}

/* GCC 对 switch 发射 trace_switch：cases[0]=数量，cases[1]=位宽(bit)，其后为各 case 值。 */
__attribute__((no_sanitize_address))
void __sanitizer_cov_trace_switch(uint64_t val, uint64_t *cases) {
    if (!cases) return;
    uint64_t n = cases[0];
    unsigned size = (unsigned)(cases[1] / 8);
    if (size == 0 || size > 8) size = 8;
    if (n > 32) n = 32;
    for (uint64_t i = 0; i < n; i++)
        cov_record_cmp(val, cases[2 + i], size, 1);
}

__attribute__((no_sanitize_address))
static void cov_write_cmps(void) {
    const char *p = getenv("COV_CMP");
    if (!p) return;
    FILE *f = fopen(p, "w");
    if (!f) return;
    for (int i = 0; i < cov_ncmps; i++)
        fprintf(f, "%u %u %llu %llu\n",
                (unsigned)cov_cmps[i].size, (unsigned)cov_cmps[i].is_const,
                (unsigned long long)cov_cmps[i].a,
                (unsigned long long)cov_cmps[i].b);
    fclose(f);
}

static void cov_write(void) {
    const char *p = getenv("COV_FILE");
    if (p) {
        FILE *f = fopen(p, "wb");
        if (f) { fwrite(cov_map, 1, sizeof(cov_map), f); fclose(f); }
    }
    const char *q = getenv("COV_PCS");
    if (q) {
        FILE *f = fopen(q, "wb");
        if (f) {
            fwrite(&cov_npcs, sizeof(int), 1, f);
            fwrite(cov_pcs, sizeof(uintptr_t), (size_t)cov_npcs, f);
            fclose(f);
        }
    }
    cov_write_cmps();
}

__attribute__((destructor))
static void cov_dump(void) {
    if (cov_dumping) return;
    cov_dumping = 1;
    cov_write();
}

/* ASAN abort_on_error=1 会走 SIGABRT，正常析构不执行；这里补一次落盘。 */
static void cov_on_signal(int sig) {
    if (!cov_dumping) {
        cov_dumping = 1;
        cov_write();
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

__attribute__((constructor))
static void cov_init(void) {
    signal(SIGABRT, cov_on_signal);
    signal(SIGSEGV, cov_on_signal);
    signal(SIGBUS, cov_on_signal);
    signal(SIGILL, cov_on_signal);
    signal(SIGFPE, cov_on_signal);
}
"""

HARNESS_TEMPLATE = r"""/* auto-generated by vulnmap discovery D2 — minimal harness */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
%INCLUDES%

static void target_api(const uint8_t *buf, size_t len) {
% BODY
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
    long n = ftell(f);
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 1; }
    if (n < 0 || n > (1 << 20)) { fclose(f); return 1; }
    uint8_t *buf = (uint8_t *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return 1; }
    size_t r = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[r] = 0;
    target_api(buf, r);
    free(buf);
    return 0;
}
"""

HARNESS_BODIES = {
    "cjson": {
        "includes": ['#include "cJSON.h"'],
        "body": """    char *dup = (char *)malloc(len + 1);
    if (!dup) return;
    memcpy(dup, buf, len);
    dup[len] = 0;
    cJSON_Minify(dup);
    cJSON *j = cJSON_Parse(dup);
    if (j) {
        char *out = cJSON_PrintUnformatted(j);
        if (out) free(out);
        cJSON_Delete(j);
    }
    free(dup);""",
    },
    "libpng": {
        "includes": ["#include <png.h>"],
        "body": """    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, buf, len)) return;
    image.format = PNG_FORMAT_RGBA;
    size_t sz = PNG_IMAGE_SIZE(image);
    void *out = malloc(sz ? sz : 1);
    if (out) {
        png_image_finish_read(&image, NULL, out, 0, NULL);
        free(out);
    }
    png_image_free(&image);""",
    },
}

JSON_TOKENS = [b'"', b"{", b"}", b"[", b"]", b":", b",", b"\\u0000", b"null",
               b"true", b"false", b"99999999999999999999", b"-", b"\\",
               b"/*", b"*/", b"\x00", b"\\\\"]
GENERIC_TOKENS = [b"FUZZ", b"\x00", b"\xff", b"\x7f", b"A" * 8,
                  b"\x00\x00\x01\x00", b"\xff\xff\xff\xff", b"%s", b"..", b"/"]


# ---------------------------------------------------------------- build
def write_cov_rt(workdir: Path) -> Path:
    path = Path(workdir) / "cov_rt.c"
    path.write_text(COV_RT_C)
    return path


def build(workdir: Path, sources: list[str | Path], *, mode: str = "api",
          harness_kind: str | None = None, harness_path: str | Path | None = None,
          includes: list[str] | None = None,
          libs: list[str] | None = None, extra_objs: list[str | Path] | None = None,
          cflags: list[str] | None = None,
          out_name: str = "fuzz_target", verbose: bool = False) -> dict:
    """编译 ASAN + trace-pc 目标。mode=api 生成 harness；mode=main 直接用目标 main。"""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    write_cov_rt(workdir)
    cov_obj = workdir / "cov_rt.o"
    # 必须单独编译：cov_rt.c 自身不能被 trace-pc 插桩，否则回调自递归
    subprocess.run(["gcc", "-c", "-O1", "cov_rt.c", "-o", "cov_rt.o"],
                   cwd=str(workdir), check=True, capture_output=True, text=True)

    cmd = ["gcc", "-g", "-O1", "-no-pie", "-fsanitize=address",
           "-fsanitize-coverage=trace-pc,trace-cmp", "-I."]
    for inc in includes or []:
        cmd += ["-I", str(inc)]
    cmd += list(cflags or [])
    cmd += [str(s) for s in sources]

    harness_file = None
    if mode == "api":
        if harness_path is not None:
            harness_file = Path(harness_path)
            if not harness_file.is_file():
                raise FileNotFoundError(f"harness not found: {harness_file}")
        else:
            if harness_kind not in HARNESS_BODIES:
                raise ValueError(f"unknown harness kind: {harness_kind}")
            spec = HARNESS_BODIES[harness_kind]
            harness = HARNESS_TEMPLATE.replace("%INCLUDES%", "\n".join(spec["includes"]))
            harness = harness.replace("% BODY", spec["body"])
            harness_file = workdir / "harness.c"
            harness_file.write_text(harness)
        cmd.append(str(harness_file))
    elif mode != "main":
        raise ValueError(f"unknown build mode: {mode}")

    cmd.append("cov_rt.o")
    cmd += [str(o) for o in (extra_objs or [])]
    cmd += list(libs or [])
    out = workdir / out_name
    cmd += ["-o", out_name]
    proc = subprocess.run(cmd, cwd=str(workdir), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("build failed: " + " ".join(cmd) + "\n" + proc.stderr[-4000:])
    return {"binary": str(out), "cmd": cmd, "cov_rt": str(workdir / "cov_rt.c"),
            "harness": str(harness_file) if harness_file else None,
            "sha256": hashlib.sha256(out.read_bytes()).hexdigest()}


# ---------------------------------------------------------------- exec
def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


SETUP_ERROR_MARKERS = ("error while loading shared libraries",
                       "exec format error",
                       "cannot execute binary file",
                       "Permission denied",
                       "No such file or directory")


def run_setup_error(returncode: int | None, log_text: str, crash: bool,
                    timed_out: bool) -> str | None:
    """隔离里“目标根本没起来”的显式信号（不是崩溃，也不能当成 0 覆盖糊过去）。

    典型场景：container 模式跑宿主构建的 ASAN 目标，镜像里没有 libasan；
    或绑定路径/权限不对。这里只做标记，不改 crash 判定。
    """
    if crash or timed_out or returncode in (None, 0):
        return None
    for marker in SETUP_ERROR_MARKERS:
        if marker in log_text:
            return f"run_setup_failed (rc={returncode}): {marker}"
    if returncode == 127:
        return "run_setup_failed (rc=127): command not found"
    return None


def run_input(binary: Path | str, data: bytes, workdir: Path | str,
              timeout: float = DEFAULT_TIMEOUT, isolation: str = "auto",
              require_isolation: bool = False) -> dict:
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    if len(data) > MAX_INPUT:
        data = data[:MAX_INPUT]
    inp = workdir / "in.bin"
    cov = workdir / "cov.bin"
    pcs = workdir / "pcs.bin"
    cmp_path = workdir / "cmp.txt"
    log = workdir / "run.log"
    for p in (cov, pcs, cmp_path):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    inp.write_bytes(data)
    env = dict(os.environ)
    env["COV_FILE"] = str(cov)
    env["COV_PCS"] = str(pcs)
    env["COV_CMP"] = str(cmp_path)
    env["ASAN_OPTIONS"] = ("detect_leaks=0:abort_on_error=1:symbolize=1:"
                            "allocator_may_return_null=1")
    timed_out = False
    started = time.time()
    iso = isol.resolve(isolation, require=require_isolation)
    # bwrap 只读根：工作目录（COV_FILE/COV_PCS/COV_CMP 落盘处）必须可写；
    # container：工作目录可写绑定、目标所在目录只读绑定、-w 固定 cwd，
    # 并把隔离器需要的环境变量用 -e 透传（bwrap/unshare 忽略这些参数）。
    bin_dir = Path(binary).resolve().parent
    cmd = isol.prefix_for(
        iso, workdir, read_only=[bin_dir], workdir=str(workdir.resolve()),
        env=["COV_FILE", "COV_PCS", "COV_CMP", "ASAN_OPTIONS"],
    ) + [str(binary), str(inp)]
    with open(log, "wb") as lf:
        proc = subprocess.Popen(cmd, stdout=lf, stderr=lf, env=env,
                                cwd=str(workdir),
                                preexec_fn=isol.preexec(iso, timeout))
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            timed_out = True
            rc = None
    elapsed = time.time() - started
    blob = log.read_bytes()
    crash = (b"AddressSanitizer" in blob or b"UndefinedBehaviorSanitizer" in blob
             or b"runtime error" in blob or (not timed_out and rc is not None and rc < 0))
    bitmap = cov.read_bytes() if cov.exists() else b""
    text = blob.decode("utf-8", errors="ignore")
    setup_error = run_setup_error(rc, text, crash, timed_out)
    operands = read_cmp_operands(cmp_path)
    return {"crash": crash, "log": text[-8000:], "setup_error": setup_error,
            "bitmap": bitmap, "pcs_path": str(pcs), "cmp_path": str(cmp_path),
            "cmp_operands": operands, "returncode": rc,
            "timeout": timed_out, "seconds": round(elapsed, 4),
            "isolation": iso["mode"], "network": iso["network"],
            "no_new_privs": iso.get("no_new_privs"), "ro_root": iso.get("ro_root"),
            "cap_drop": iso.get("cap_drop"), "pidns": iso.get("pidns")}


# ---------------------------------------------------------------- 字典（P2）
DICT_MAX = 96
CMP_OPERAND_MAX = 512
STR_LIT = re.compile(r'"((?:[^"\\\n]|\\.){2,40})"')
NUM_LIT = re.compile(r"\b(0x[0-9a-fA-F]{1,16}|\d{1,10})\b")
# 这些常量没有字典价值：0/1 到处都是，反而稀释变异
TRIVIAL_VALUES = {0, 1, 2, 0xFF, 0xFFFF}


def read_cmp_operands(cmp_path: Path | str, limit: int = CMP_OPERAND_MAX) -> list[dict]:
    """解析 cov_rt.c 落盘的比较记录：size is_const a b（每行一条）。"""
    cmp_path = Path(cmp_path)
    if not cmp_path.exists():
        return []
    out: list[dict] = []
    try:
        text = cmp_path.read_text(errors="ignore")
    except OSError:
        return []
    for line in text.splitlines()[:limit]:
        parts = line.split()
        if len(parts) != 4:
            continue
        try:
            size, is_const, a, b = (int(parts[0]), int(parts[1]),
                                    int(parts[2]), int(parts[3]))
        except ValueError:
            continue
        out.append({"size": size, "is_const": bool(is_const), "a": a, "b": b})
    return out


def _numeric_tokens(value: int, size: int | None = None) -> list[bytes]:
    """把数值同时给出 ASCII 与定宽小端/大端形态，便于命中二进制长度字段。"""
    if value < 0:
        return []
    toks = [str(value).encode()]
    if value > 1:
        toks.append(hex(value).encode())
    for width in ((size,) if size in (1, 2, 4, 8) else (2, 4, 8)):
        mask = (1 << (8 * width)) - 1
        if value <= mask:
            try:
                toks.append(value.to_bytes(width, "little"))
                toks.append(value.to_bytes(width, "big"))
            except OverflowError:
                pass
    return toks


def dictionary_from_source(text: str, limit: int = DICT_MAX) -> list[bytes]:
    """从源码窗口抽字符串字面量/数字字面量做 fuzz 字典。

    只读文本，不执行、不解析语法树；抽到的都是目标自己写死的常量，
    因此变异出"像目标认识的输入"的概率更高。
    """
    tokens: list[bytes] = []
    for lit in STR_LIT.findall(text or ""):
        raw = lit.encode("utf-8", "ignore")
        if 2 <= len(raw) <= 40:
            tokens.append(raw)
    for num in NUM_LIT.findall(text or ""):
        try:
            value = int(num, 0)
        except ValueError:
            continue
        if value in TRIVIAL_VALUES:
            continue
        tokens.extend(_numeric_tokens(value))
    return _dedupe_bytes(tokens)[:limit]


def dictionary_from_sources(paths, limit: int = DICT_MAX) -> list[bytes]:
    tokens: list[bytes] = []
    for path in paths or []:
        try:
            text = Path(path).read_text(errors="ignore")
        except OSError:
            continue
        tokens.extend(dictionary_from_source(text, limit))
        if len(tokens) >= limit:
            break
    return _dedupe_bytes(tokens)[:limit]


def dictionary_from_operands(operands: list[dict], limit: int = DICT_MAX) -> list[bytes]:
    """比较操作数 → 字典（跳过 0/1 这类无信息常量）。"""
    tokens: list[bytes] = []
    for rec in operands or []:
        size = rec.get("size") if rec.get("size") in (1, 2, 4, 8) else None
        for value in (rec.get("a"), rec.get("b")):
            if not isinstance(value, int) or value in TRIVIAL_VALUES:
                continue
            tokens.extend(_numeric_tokens(value, size))
    return _dedupe_bytes(tokens)[:limit]


def merge_dictionary(*groups, limit: int = DICT_MAX) -> list[bytes]:
    """合并多组字典候选（去重 + 截断），保持先出现的优先。"""
    merged: list[bytes] = []
    for group in groups:
        merged.extend(group or [])
    return _dedupe_bytes(merged)[:limit]


def _dedupe_bytes(items: list[bytes]) -> list[bytes]:
    seen, out = set(), []
    for item in items:
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


# ---------------------------------------------------------------- mutate
def _tokens(data: bytes, extra: list[bytes] | None = None) -> list[bytes]:
    base = JSON_TOKENS if (b"{" in data or b'"' in data) else GENERIC_TOKENS
    if not extra:
        return base
    return _dedupe_bytes(list(extra) + list(base))


def mutate(rng: random.Random, data: bytes, corpus: list[bytes],
           dict_tokens: list[bytes] | None = None) -> bytes:
    b = bytearray(data)
    tokens = _tokens(data, dict_tokens)
    op = rng.randrange(10)
    if op == 0 and b:
        b[rng.randrange(len(b))] = rng.randrange(256)
    elif op == 1:
        pos = rng.randrange(len(b) + 1)
        b[pos:pos] = b"".join(rng.choice(tokens) for _ in range(rng.randrange(1, 4)))
    elif op == 2 and len(b) > 2:
        start = rng.randrange(len(b))
        del b[start:start + rng.randrange(1, 16)]
    elif op == 3 and corpus:
        other = rng.choice(corpus)
        if other:
            cut = rng.randrange(len(b) + 1)
            b = b[:cut] + other[rng.randrange(len(other)):]
    elif op == 4 and b:
        start = rng.randrange(len(b))
        end = min(len(b), start + rng.randrange(1, 32))
        b[start:end] = rng.choice(tokens) * rng.randrange(1, 16)
    elif op == 5:
        b.extend(rng.choice(tokens))
    elif op == 6 and b:
        # 长度字段：把 2/4 字节窗口写成边界值
        width = rng.choice((2, 4))
        if len(b) >= width:
            off = rng.randrange(len(b) - width + 1)
            val = rng.choice((0, 1, (1 << (8 * width)) - 1, 0x7fff, 0x100))
            b[off:off + width] = val.to_bytes(width, "little")
    elif op == 7 and b:
        b = bytearray(rng.choice(corpus)) if corpus else b
    elif op == 9 and dict_tokens and b:
        # 字典变异：把目标里真实出现过的常量塞进输入
        tok = rng.choice(dict_tokens)
        pos = rng.randrange(len(b) + 1)
        b[pos:pos] = tok
    else:
        if b:
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    if len(b) > MAX_INPUT:
        b = b[:MAX_INPUT]
    return bytes(b)


# ---------------------------------------------------------------- 结构化变异（P2）
PNG_SIG = b"\x89PNG\r\n\x1a\n"
TIFF_MAGICS = (b"II*\x00", b"MM\x00*")


def _be32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "big")


def png_chunks(data: bytes) -> list[dict]:
    """容错解析 PNG chunk；保留原始偏移，供长度字段变异使用。"""
    chunks: list[dict] = []
    if not data.startswith(PNG_SIG):
        return chunks
    off = 8
    while off + 8 <= len(data):
        length = _be32(data, off)
        ctype = data[off + 4:off + 8]
        if len(ctype) != 4 or not re.fullmatch(rb"[A-Za-z]{4}", ctype):
            break
        body_end = off + 8 + length
        crc_ok = body_end + 4 <= len(data)
        chunks.append({"off": off, "len": length, "type": ctype,
                       "body": data[off + 8:min(body_end, len(data))],
                       "crc_ok": crc_ok})
        if not crc_ok:
            break
        off = body_end + 4
    return chunks


def png_build(chunks: list[dict]) -> bytes:
    out = bytearray(PNG_SIG)
    for chunk in chunks:
        body = chunk["body"]
        out += len(body).to_bytes(4, "big") + chunk["type"] + body
        crc = zlib.crc32(chunk["type"] + body) & 0xFFFFFFFF
        if chunk.get("crc_ok", True):
            out += crc.to_bytes(4, "big")
        else:
            out += b"\x00\x00\x00\x00"
    return bytes(out)


PNG_DIM_PAIRS = [(65536, 65536), (100000, 100000), (65535, 65537),
                 (131072, 32768), (0xFFFFFFFF, 0xFFFFFFFF), (1, 0xFFFFFFFF)]
PNG_DIMS = [0, 1, 2, 64, 256, 1024, 65535, 65536, 65536, 100000, 0x7FFFFFFF]
PNG_BITDEPTH = [0, 1, 2, 4, 8, 16, 32, 255]
PNG_COLORTYPE = [0, 2, 3, 4, 6, 7, 255]
PNG_FILTER = [0, 1, 2, 3, 4, 255]
PNG_INTERLACE = [0, 1, 2, 255]


def mutate_png(rng: random.Random, data: bytes, corpus: list[bytes],
               dict_tokens: list[bytes] | None = None) -> bytes:
    """保持 chunk 骨架，集中打 IHDR 尺寸/位深、IDAT、长度字段与 chunk 顺序。"""
    chunks = png_chunks(data)
    if not chunks:
        return mutate(rng, data, corpus, dict_tokens)
    op = rng.choices(range(9), weights=[4, 3, 1, 1, 1, 1, 1, 1, 1])[0]

    if op == 0 and chunks[0]["type"] == b"IHDR" and len(chunks[0]["body"]) >= 13:
        body = bytearray(chunks[0]["body"])
        if rng.random() < 0.6:
            width, height = rng.choice(PNG_DIM_PAIRS)
        else:
            width, height = rng.choice(PNG_DIMS), rng.choice(PNG_DIMS)
        body[0:4] = int(width & 0xFFFFFFFF).to_bytes(4, "big")
        body[4:8] = int(height & 0xFFFFFFFF).to_bytes(4, "big")
        body[8] = rng.choice(PNG_BITDEPTH)
        body[9] = rng.choice(PNG_COLORTYPE)
        body[10] = rng.choice([0, 1, 255])
        body[11] = rng.choice(PNG_FILTER)
        body[12] = rng.choice(PNG_INTERLACE)
        chunks[0]["body"] = bytes(body)
    elif op == 1:
        idat = [i for i, c in enumerate(chunks) if c["type"] == b"IDAT"]
        if idat:
            i = rng.choice(idat)
            body = bytearray(chunks[i]["body"])
            mode = rng.randrange(4)
            if mode == 0:
                body.extend(b"A" * rng.randrange(1, 256))
            elif mode == 1 and body:
                start = rng.randrange(len(body))
                del body[start:start + rng.randrange(1, 32)]
            elif mode == 2:
                body[0:2] = rng.choice([b"\x78\x01", b"\x78\x9c", b"\x00\x00", b"\xff\xff"])
            else:
                body = bytearray(bytes(rng.randrange(256)
                                       for _ in range(rng.randrange(1, 128))))
            chunks[i]["body"] = bytes(body)
    elif op == 2:
        raw = bytearray(png_build(chunks))
        chunk = rng.choice(chunks)
        off = chunk["off"]
        if off + 4 <= len(raw):
            value = rng.choice([0, 1, 4, 64, 0xFFFF, 0xFFFFFFFF,
                                len(chunk["body"]) + 1])
            raw[off:off + 4] = value.to_bytes(4, "big")
            return bytes(raw)
    elif op == 3:
        chunks.insert(rng.randrange(1, len(chunks) + 1), dict(rng.choice(chunks)))
    elif op == 4:
        cand = [i for i, c in enumerate(chunks) if c["type"] != b"IHDR"]
        if cand:
            chunks.pop(rng.choice(cand))
    elif op == 5:
        ctype = rng.choice([b"tEXt", b"PLTE", b"tRNS", b"bKGD", b"sRGB", b"gAMA", b"pHYs"])
        body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 32)))
        pos = next((i for i, c in enumerate(chunks) if c["type"] in (b"IDAT", b"IEND")),
                   len(chunks))
        chunks.insert(pos, {"type": ctype, "body": body, "crc_ok": True})
    elif op == 6:
        rng.choice(chunks)["crc_ok"] = False
    elif op == 7:
        raw = png_build(chunks)
        if len(raw) > 20:
            return raw[:rng.randrange(8, len(raw))]
        return raw
    else:
        if len(chunks) > 2:
            i = rng.randrange(1, len(chunks))
            chunk = chunks.pop(i)
            chunks.insert(rng.randrange(1, len(chunks) + 1), chunk)
    return png_build(chunks)


def _tiff_byteorder(data: bytes) -> str | None:
    if data[:2] == b"II":
        return "little"
    if data[:2] == b"MM":
        return "big"
    return None


def tiff_entries(data: bytes) -> dict | None:
    order = _tiff_byteorder(data)
    if order is None or len(data) < 8:
        return None
    magic = int.from_bytes(data[2:4], order)
    if magic != 42:
        return None
    ifd = int.from_bytes(data[4:8], order)
    if ifd + 2 > len(data):
        return None
    count = int.from_bytes(data[ifd:ifd + 2], order)
    entries = []
    for i in range(min(count, 64)):
        off = ifd + 2 + i * 12
        if off + 12 > len(data):
            break
        entries.append({
            "off": off,
            "tag": int.from_bytes(data[off:off + 2], order),
            "type": int.from_bytes(data[off + 2:off + 4], order),
            "count": int.from_bytes(data[off + 4:off + 8], order),
            "value": data[off + 8:off + 12],
        })
    return {"order": order, "ifd": ifd, "count": count, "entries": entries}


def mutate_tiff(rng: random.Random, data: bytes, corpus: list[bytes],
                dict_tokens: list[bytes] | None = None) -> bytes:
    """TIFF：保留 endian/IFD 骨架，变异 tag 类型、count、offset 与 Strip 字段。"""
    info = tiff_entries(data)
    if not info:
        return mutate(rng, data, corpus, dict_tokens)
    raw = bytearray(data)
    order = info["order"]

    def put(off: int, value: int, size: int) -> None:
        raw[off:off + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, order)

    entries = info["entries"]
    op = rng.choices(range(9), weights=[2, 3, 2, 2, 2, 2, 2, 1, 2])[0]
    if op == 0:
        put(info["ifd"], rng.choice([0, 1, 2, 10, 100, 0xFFFF]), 2)
    elif op == 1 and entries:
        entry = rng.choice(entries)
        put(entry["off"] + 2, rng.choice([0, 1, 2, 3, 4, 5, 11, 12, 0xFFFF]), 2)
        put(entry["off"] + 4, rng.choice([0, 1, 2, 0xFFFF, 0xFFFFFFFF]), 4)
    elif op == 2 and entries:
        entry = rng.choice(entries)
        put(entry["off"] + 8, rng.choice([0, 8, 0xFFFF, 0xFFFFFFF0]), 4)
    elif op == 3:
        put(info["ifd"], min(info["count"] + rng.randrange(1, 4), 0xFFFF), 2)
    elif op == 4:
        for entry in entries:
            if entry["tag"] in (0x111, 0x117):
                put(entry["off"] + 8, rng.choice([0, 1, 0xFFFF, 0x7FFFFFFF]), 4)
    elif op == 5:
        # 头部 IFD 偏移
        put(4, rng.choice([0, 2, 8, max(0, len(data) - 2), 0xFFFFFFF0]), 4)
    elif op == 6 and entries:
        # 重新贴 tag：宽/高/位深/压缩/Photometric/Strip/Planar/ExtraSamples
        entry = rng.choice(entries)
        put(entry["off"], rng.choice([0x100, 0x101, 0x102, 0x103, 0x106,
                                      0x111, 0x115, 0x116, 0x117, 0x11A,
                                      0x11B, 0x11C, 0x142, 0x143, 0x144,
                                      0x145, 0x152]), 2)
        put(entry["off"] + 2, rng.choice([1, 3, 4, 5, 0xFFFF]), 2)
        put(entry["off"] + 4, rng.choice([0, 1, 2, 3, 4, 0xFFFF, 0xFFFFFFFF]), 4)
        put(entry["off"] + 8, rng.choice([0, 1, 2, 8, 0xFFFF, 0xFFFFFFFF]), 4)
    elif op == 7:
        # 下一个 IFD 指针
        next_off = info["ifd"] + 2 + info["count"] * 12
        if next_off + 4 <= len(data):
            put(next_off, rng.choice([0, info["ifd"], 8, len(data) - 4, 0xFFFFFFF0]), 4)
    else:
        for entry in entries:
            if entry["tag"] in (0x100, 0x101, 0x142, 0x143):
                put(entry["off"] + 8,
                    rng.choice([0, 1, 2, 16, 64, 0xFFFF, 0x7FFFFFFF]), 4)
    return bytes(raw)


def mutate_for_format(rng: random.Random, data: bytes, corpus: list[bytes],
                      fmt: str | None = None,
                      dict_tokens: list[bytes] | None = None) -> bytes:
    fmt = (fmt or "").lower()
    if fmt == "png" and data.startswith(PNG_SIG):
        return mutate_png(rng, data, corpus, dict_tokens)
    if fmt == "tiff" and data[:4] in TIFF_MAGICS:
        return mutate_tiff(rng, data, corpus, dict_tokens)
    return mutate(rng, data, corpus, dict_tokens)


# ---------------------------------------------------------------- worker
def _load_seeds(corpus_dir: Path) -> list[bytes]:
    seeds = []
    if corpus_dir.exists():
        for path in sorted(corpus_dir.glob("*")):
            if path.is_file():
                try:
                    data = path.read_bytes()
                except OSError:
                    continue
                if data:
                    seeds.append(data)
    return seeds or [b'{"a":1}']


def _save_crash(crash_dir: Path, data: bytes, log: str) -> str:
    crash_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()[:16]
    (crash_dir / f"crash-{digest}.bin").write_bytes(data)
    (crash_dir / f"crash-{digest}.log").write_text(log)
    return digest


def worker(binary: str, seed: int, duration: float, corpus_dir: str,
           crash_dir: str, stats_path: str, timeout: float = DEFAULT_TIMEOUT,
           max_corpus: int = MAX_CORPUS, fmt: str | None = None,
           isolation: str = "auto", require_isolation: bool = False,
           dictionary: list[bytes] | None = None) -> None:
    rng = random.Random(seed)
    cdir = Path(corpus_dir)
    crash_dir = Path(crash_dir)
    cdir.mkdir(parents=True, exist_ok=True)
    crash_dir.mkdir(parents=True, exist_ok=True)
    corpus = _load_seeds(cdir)
    dict_tokens = list(dictionary or [])
    work = Path(tempfile.mkdtemp(prefix=f"covw-{seed}-"))
    seen = bytearray(BITMAP_BYTES)
    stats = {"seed": seed, "execs": 0, "crashes": 0, "seconds": 0.0,
             "corpus": len(corpus), "first_crash_seconds": None,
             "first_crash_execs": None, "timeouts": 0, "new_coverage": 0,
             "seed_count": len(corpus), "dict_tokens": len(dict_tokens),
             "cmp_operands_seen": 0, "setup_errors": 0, "setup_error": None}
    started = time.time()

    def absorb_cmps(result: dict) -> None:
        """比较操作数 → 字典（进程内学习，供后续变异使用）。"""
        operands = result.get("cmp_operands") or []
        if not operands:
            return
        stats["cmp_operands_seen"] += len(operands)
        fresh = dictionary_from_operands(operands, DICT_MAX)
        if fresh:
            dict_tokens[:] = _dedupe_bytes(fresh + dict_tokens)[:DICT_MAX]
            stats["dict_tokens"] = len(dict_tokens)

    def absorb(result: dict) -> int:
        bitmap = result["bitmap"]
        new = 0
        limit = min(len(bitmap), BITMAP_BYTES)
        for i in range(limit):
            if bitmap[i] and not seen[i]:
                seen[i] = 1
                new += 1
        return new

    try:
        # 先跑种子，拿到初识覆盖；种子崩溃同样记为 crash
        for data in list(corpus):
            result = run_input(binary, data, work, timeout, isolation, require_isolation)
            stats["execs"] += 1
            if result["timeout"]:
                stats["timeouts"] += 1
            if result.get("setup_error"):
                stats["setup_errors"] += 1
                stats["setup_error"] = result["setup_error"]
                if stats["execs"] >= 3 and not stats["new_coverage"]:
                    stats["aborted"] = "setup_error"
                    stats["seconds"] = round(time.time() - started, 2)
                    Path(stats_path).write_text(json.dumps(stats) + "\n")
                    return
            stats["new_coverage"] += absorb(result)
            absorb_cmps(result)
            if result["crash"]:
                stats["crashes"] += 1
                stats["first_crash_seconds"] = round(time.time() - started, 3)
                stats["first_crash_execs"] = stats["execs"]
                _save_crash(crash_dir, data, result["log"])
                stats["seconds"] = round(time.time() - started, 2)
                Path(stats_path).write_text(json.dumps(stats) + "\n")
                return

        while time.time() - started < duration:
            base = rng.choice(corpus)
            data = mutate_for_format(rng, base, corpus, fmt, dict_tokens)
            result = run_input(binary, data, work, timeout, isolation, require_isolation)
            absorb_cmps(result)
            stats["execs"] += 1
            if result["timeout"]:
                stats["timeouts"] += 1
            if result.get("setup_error"):
                stats["setup_errors"] += 1
                stats["setup_error"] = result["setup_error"]
            new = absorb(result)
            if new:
                stats["new_coverage"] += new
                if len(corpus) < max_corpus:
                    corpus.append(data)
                    digest = hashlib.sha256(data).hexdigest()[:16]
                    (cdir / f"seed-{digest}").write_bytes(data)
            if result["crash"]:
                stats["crashes"] += 1
                stats["first_crash_seconds"] = round(time.time() - started, 3)
                stats["first_crash_execs"] = stats["execs"]
                _save_crash(crash_dir, data, result["log"])
                break
        stats["corpus"] = len(corpus)
        stats["seconds"] = round(time.time() - started, 2)
        Path(stats_path).write_text(json.dumps(stats) + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_parallel(binary: Path | str, corpus_dir: Path | str, crash_dir: Path | str,
                 stats_dir: Path | str, seconds: float, workers: int = 4,
                 timeout: float = DEFAULT_TIMEOUT, fmt: str | None = None,
                 isolation: str = "auto", require_isolation: bool = False,
                 dictionary: list[bytes] | None = None) -> dict:
    """multiprocessing 启动 N 个 worker，返回聚合统计。"""
    corpus_dir = Path(corpus_dir)
    crash_dir = Path(crash_dir)
    stats_dir = Path(stats_dir)
    for d in (corpus_dir, crash_dir, stats_dir):
        d.mkdir(parents=True, exist_ok=True)
    iso = isol.resolve(isolation, require=require_isolation)
    procs = []
    for i in range(max(1, workers)):
        path = stats_dir / f"w{i}.json"
        p = mp.Process(target=worker, args=(str(binary), i + 1, seconds,
                                            str(corpus_dir), str(crash_dir),
                                            str(path), timeout, MAX_CORPUS, fmt,
                                            isolation, require_isolation,
                                            list(dictionary or [])))
        p.start()
        procs.append(p)
    for p in procs:
        p.join()
    result = aggregate(stats_dir, crash_dir, corpus_dir)
    result["isolation"] = iso["mode"]
    result["network"] = iso["network"]
    return result


def aggregate(stats_dir: Path, crash_dir: Path, corpus_dir: Path) -> dict:
    stats_dir, crash_dir, corpus_dir = Path(stats_dir), Path(crash_dir), Path(corpus_dir)
    execs = crashes = timeouts = new_cov = setup_errors = 0
    per_worker = []
    firsts = []
    setup_error = None
    for path in sorted(stats_dir.glob("w*.json")):
        try:
            d = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        per_worker.append(d)
        execs += d.get("execs", 0)
        crashes += d.get("crashes", 0)
        timeouts += d.get("timeouts", 0)
        new_cov += d.get("new_coverage", 0)
        setup_errors += d.get("setup_errors", 0)
        setup_error = setup_error or d.get("setup_error")
        if d.get("first_crash_seconds") is not None:
            firsts.append(d["first_crash_seconds"])
    return {
        "execs": execs,
        "crashes": crashes,
        "timeouts": timeouts,
        "new_coverage_bits": new_cov,
        "setup_errors": setup_errors,
        "setup_error": setup_error,
        "workers": len(per_worker),
        "first_crash_seconds": min(firsts) if firsts else None,
        "crash_files": len(list(crash_dir.glob("crash-*.bin"))) if crash_dir.exists() else 0,
        "corpus_files": len([p for p in corpus_dir.glob("*") if p.is_file()]) if corpus_dir.exists() else 0,
        "per_worker": per_worker,
    }


def probe_first_crash(binary: Path | str, seeds: list[bytes], workdir: Path | str,
                      rng_seed: int = 1, timeout: float = DEFAULT_TIMEOUT,
                      max_execs: int = 2000, fmt: str | None = None,
                      isolation: str = "auto", require_isolation: bool = False,
                      dictionary: list[bytes] | None = None) -> dict:
    """单进程探针：先跑种子，再变异，直到首次崩溃或预算耗尽（用于 A/B）。"""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(rng_seed)
    corpus = list(seeds) or [b'{"a":1}']
    dict_tokens = list(dictionary or [])
    started = time.time()
    execs = 0

    def done(crash: bool, log: str = "") -> dict:
        return {"crash": crash, "execs": execs,
                "seconds": round(time.time() - started, 3), "log": log[-2000:]}

    for data in list(corpus):
        result = run_input(binary, data, workdir, timeout, isolation, require_isolation)
        execs += 1
        if result["crash"]:
            return done(True, result["log"])
    while execs < max_execs:
        data = mutate_for_format(rng, rng.choice(corpus), corpus, fmt, dict_tokens)
        result = run_input(binary, data, workdir, timeout, isolation, require_isolation)
        if result.get("cmp_operands"):
            fresh = dictionary_from_operands(result["cmp_operands"], DICT_MAX)
            dict_tokens[:] = _dedupe_bytes(fresh + dict_tokens)[:DICT_MAX]
        execs += 1
        if result["crash"]:
            return done(True, result["log"])
    return done(False)


def collect_pcs(binary: Path | str, corpus_dir: Path | str, workdir: Path | str,
                timeout: float = DEFAULT_TIMEOUT, limit: int = 400,
                isolation: str = "auto", require_isolation: bool = False) -> list[int]:
    """把语料重跑一遍，取 COV_PCS 并集，供 addr2line 归属。"""
    from .coverage_map import read_pcs
    corpus_dir, workdir = Path(corpus_dir), Path(workdir)
    binary = Path(binary)
    workdir.mkdir(parents=True, exist_ok=True)
    pcs: set[int] = set()
    files = sorted(p for p in corpus_dir.glob("*") if p.is_file())[:limit]
    for i, path in enumerate(files):
        sub = workdir / f"c{i}"
        sub.mkdir(exist_ok=True)
        run_input(binary, path.read_bytes(), sub, timeout, isolation, require_isolation)
        pcs.update(read_pcs(sub / "pcs.bin"))
    return sorted(pcs)


def attribute_coverage(binary: Path | str, corpus_dir: Path | str, ledger: dict,
                       root: Path | str, workdir: Path | str,
                       isolation: str = "auto", require_isolation: bool = False) -> dict:
    """collect_pcs + addr2line 归属，返回覆盖统计并写回 ledger。"""
    from .coverage_map import apply_to_ledger
    pcs = collect_pcs(binary, corpus_dir, workdir, isolation=isolation,
                      require_isolation=require_isolation)
    return apply_to_ledger(Path(binary), pcs, ledger, Path(root))
