"""P4：target.yaml → campaign 的构建/harness 自动化。

只描述“怎么构建、怎么喂输入”，不做漏洞判断。字段：
  name / root / format
  sources / includes
  build: {mode: main|api, system: auto|main|api|configure|cmake,
          harness: cjson|libpng, harness_path, cflags, libs,
          extra_objs, extra_objs_glob, out,
          asan, coverage, shared, configure_args, make_targets, cmake_args}
  fuzz: {seconds, workers, timeout}

两段职责严格分开：
1. 静态草稿（autodetect/write_draft）：只读识别，**绝不执行**目标自带的
   configure/Makefile/脚本；
2. 隔离构建（build_library）：只有显式调用才执行目标构建系统，且必须在
   bwrap 只读源码 + 可写构建目录里跑；隔离不可用直接失败（fail-closed），
   执行日志逐条落盘，失败抛 BuildError 而不是静默返回空归档。
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import isolation as isol
from . import profile as d0

try:  # PyYAML 可选：缺失时退化为 JSON（JSON 是 YAML 子集）
    import yaml
except ImportError:  # pragma: no cover - 环境相关
    yaml = None

DEFAULT_FUZZ = {"seconds": 5.0, "workers": 4, "timeout": 2.0}

# 只做静态识别：autodetect 绝不执行目标自带的 configure/Makefile/脚本
PREBUILT_GLOBS = ("**/.libs/*.a", "**/*.a")
PREBUILT_LIMIT = 16
# 出现这些文件说明真实构建方式由项目自己的构建系统决定，草稿必须人工复核
BUILD_SYSTEM_FILES = ("configure", "configure.ac", "CMakeLists.txt",
                      "Makefile.am", "meson.build")

# 构建系统枚举：auto 按源码布局探测，其余为显式选择
BUILD_SYSTEMS = ("auto", "main", "api", "configure", "cmake")
CONFIGURE_FILE = "configure"
CMAKE_FILE = "CMakeLists.txt"

# 构建期 CFLAGS：ASAN 负责判崩溃，trace-pc/trace-cmp 负责把库代码也纳入覆盖
DEFAULT_BUILD_CFLAGS = ("-g", "-O1", "-fno-omit-frame-pointer")
ASAN_CFLAGS = ("-fsanitize=address",)
COVERAGE_CFLAGS = ("-fsanitize-coverage=trace-pc,trace-cmp",)

BUILD_TIMEOUT = 1800.0
BUILD_LOG = "build.log"
LOG_STREAM_LIMIT = 200_000        # 单条命令的 stdout/stderr 保留上限（超过留尾部）
ARCHIVE_LIMIT = 32
# 已 in-tree 配置过的源码树会让 out-of-tree configure 直接报
# "source directory already configured"：auto 时复制一份干净树到隔离目录
CONFIGURED_MARKERS = ("config.status", "CMakeCache.txt")
SOURCE_COPY_IGNORE = ("config.status", "config.log", "config.cache", "CMakeCache.txt",
                      "CMakeFiles", ".libs", "*.o", "*.lo", "*.la", "*.a", "*.so*")

# configure/cmake 自身要编译并链接测试程序；-fsanitize-coverage=trace-pc 需要
# 回调符号，否则 AC_CHECK_FUNCS 之类全部链接失败（探测静默退化）。这里给弱定义，
# 最终 fuzz 链接时 cov_rt.o 的强定义会覆盖它们。
COV_SHIM_C = r"""/* weak sanitizer-coverage stubs for configure/cmake link probes */
#include <stdint.h>
#define WEAK __attribute__((weak))
WEAK void __sanitizer_cov_trace_pc(void) {}
WEAK void __sanitizer_cov_trace_pc_guard(uint32_t *guard) { (void)guard; }
WEAK void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    (void)start; (void)stop;
}
WEAK void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_switch(uint64_t val, uint64_t *cases) {
    (void)val; (void)cases;
}
WEAK void __sanitizer_cov_trace_cmpf(float a, float b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_cmpd(double a, double b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmpf(float a, float b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_const_cmpd(double a, double b) { (void)a; (void)b; }
WEAK void __sanitizer_cov_trace_div4(uint32_t v) { (void)v; }
WEAK void __sanitizer_cov_trace_div8(uint64_t v) { (void)v; }
"""


class BuildError(RuntimeError):
    """隔离构建失败；带落盘日志路径与命令记录，不允许静默。"""

    def __init__(self, message: str, *, result: dict | None = None):
        super().__init__(message)
        self.result = result or {}
        self.log_path = (result or {}).get("log")


def find(target: Path) -> Path | None:
    target = Path(target)
    for name in ("target.yaml", "target.yml"):
        path = target / name
        if path.is_file():
            return path
    return None


def _resolve(root: Path, value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (root / path)


def load(path: Path) -> dict:
    """读 YAML；路径字段相对 root（默认 yaml 所在目录）解析。"""
    path = Path(path).resolve()
    text = path.read_text(encoding="utf-8")
    if yaml is not None:
        data = yaml.safe_load(text) or {}
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RuntimeError("target.yaml 需要 PyYAML，或改用 JSON 语法") from exc
    if not isinstance(data, dict):
        raise ValueError(f"target yaml must be a mapping: {path}")
    root = _resolve(path.parent, data.get("root") or ".")
    root = root.resolve()
    spec = {
        "path": str(path),
        "root": str(root),
        "name": data.get("name") or root.name,
        "format": (data.get("format") or "unknown").lower(),
        "sources": [str(_resolve(root, s)) for s in data.get("sources", [])],
        "includes": [str(_resolve(root, s)) for s in data.get("includes", [])],
        "build": dict(data.get("build") or {}),
        "fuzz": {**DEFAULT_FUZZ, **(data.get("fuzz") or {})},
    }
    build = spec["build"]
    system = str(build.get("system") or "auto").strip().lower()
    if system not in BUILD_SYSTEMS:
        raise ValueError(f"unknown build.system {system!r}; "
                         f"expected one of {', '.join(BUILD_SYSTEMS)}")
    build["system"] = system
    for key in ("harness_path",):
        if build.get(key):
            build[key] = str(_resolve(root, build[key]))
    build["extra_objs"] = [str(_resolve(root, o)) for o in build.get("extra_objs", [])]
    pattern = build.get("extra_objs_glob")
    if pattern:
        build["extra_objs"].extend(sorted(glob.glob(str(_resolve(root, pattern)),
                                                     recursive=True)))
    exclude = {str(_resolve(root, o)) for o in build.get("exclude_objs", [])}
    if exclude:
        build["extra_objs"] = [o for o in build["extra_objs"] if o not in exclude]
    build["libs"] = list(build.get("libs") or [])
    build["cflags"] = list(build.get("cflags") or [])
    return spec


def prebuilt_objs(target: Path, limit: int = PREBUILT_LIMIT) -> list[Path]:
    """静态枚举已构建的静态库（*.libs/*.a、*.a），供 extra_objs 使用。

    只读目录，不调用 make/configure；顺序确定，便于草稿可复现。
    """
    target = Path(target)
    found: list[Path] = []
    seen: set[Path] = set()
    for pattern in PREBUILT_GLOBS:
        for path in sorted(target.glob(pattern)):
            if len(found) >= limit:
                return found
            if not path.is_file() or path in seen:
                continue
            seen.add(path)
            found.append(path)
    return found


def build_system_files(target: Path) -> list[str]:
    """目标自带构建系统的入口文件（只做存在性判断）。"""
    target = Path(target)
    return [name for name in BUILD_SYSTEM_FILES if (target / name).is_file()]


def detect_build_system(target: Path) -> str | None:
    """按源码布局判定构建系统：configure 优先（autotools 是上位），其次 cmake。

    只做存在性判断，不执行任何文件。两者都没有时返回 None。
    """
    target = Path(target)
    if (target / CONFIGURE_FILE).is_file():
        return "configure"
    if (target / CMAKE_FILE).is_file():
        return "cmake"
    return None


def resolve_build_system(spec: dict) -> str:
    """target.yaml 的 build.system 归一：auto → 布局探测 → mode 兜底。"""
    build = spec.get("build") or {}
    system = str(build.get("system") or "auto").strip().lower()
    if system not in BUILD_SYSTEMS:
        raise ValueError(f"unknown build.system {system!r}; "
                         f"expected one of {', '.join(BUILD_SYSTEMS)}")
    if system != "auto":
        return system
    root = Path(spec.get("root") or ".")
    detected = detect_build_system(root)
    if detected:
        return detected
    mode = str(build.get("mode") or "api").strip().lower()
    return mode if mode in ("main", "api") else "api"


def _rel(root: Path, path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(root))
    except ValueError:
        return str(path)


def autodetect(target: Path) -> dict:
    """从源码布局生成 target.yaml 草稿；复杂项目标记 needs_review。"""
    target = Path(target).resolve()
    prof = d0.scan(target)
    sources = [target / s for s in prof.get("sources", [])]
    fmt = (prof.get("formats") or ["unknown"])[0]
    names = {p.name for p in sources}
    if any(n.startswith("tif_") for n in names) or "tiffio.h" in names:
        fmt = "tiff"
    elif "png.h" in names or "png.c" in names:
        fmt = "png"

    cjson = next((p for p in sources if p.name == "cJSON.c"), None)
    if cjson is not None:
        return {
            "name": target.name, "root": ".", "format": "json",
            "sources": [_rel(target, cjson)], "includes": ["."],
            "build": {"mode": "api", "harness": "cjson"},
            "fuzz": dict(DEFAULT_FUZZ), "needs_review": False,
        }

    systems = build_system_files(target)
    if systems:
        archives = prebuilt_objs(target)
        build = {"mode": "api", "harness_path": "harness.c",
                 "system": detect_build_system(target) or "auto",
                 "extra_objs_glob": "**/.libs/*.a", "libs": []}
        reasons = []
        if systems:
            reasons.append(
                "目标自带构建系统（" + ", ".join(systems) + "）：草稿只做静态识别，"
                "构建请用 targetspec.build_library 在隔离目录执行"
                "（configure/cmake，ASAN+coverage CFLAGS）")
        if archives:
            build["extra_objs"] = [_rel(target, path) for path in archives]
            reasons.append(f"静态识别到 {len(archives)} 个预构建静态库（*.a），"
                           "已加入 extra_objs；若重建请同步更新")
        else:
            reasons.append("未发现预构建 *.a：请先执行隔离构建（configure/cmake），"
                           "否则链接会失败")
        reasons.append("harness.c 需按目标 API 手写：草稿不猜 API 签名")
        return {
            "name": target.name, "root": ".", "format": fmt,
            "sources": [], "includes": ["."],
            "build": build,
            "fuzz": dict(DEFAULT_FUZZ), "needs_review": True,
            "needs_review_reasons": reasons,
        }

    c_files = [p for p in sources if p.suffix in {".c", ".cc", ".cpp"}]
    mains = []
    for path in c_files:
        try:
            if re.search(r"\bmain\s*\(", path.read_text(errors="ignore")):
                mains.append(path)
        except OSError:
            continue
    if mains:
        main = sorted(mains, key=lambda p: (len(p.relative_to(target).parts), str(p)))[0]
        siblings = [p for p in c_files if p != main and p.parent == main.parent]
        includes = sorted({_rel(target, p.parent) for p in [main] + siblings})
        systems = build_system_files(target)
        spec = {
            "name": target.name, "root": ".", "format": fmt,
            "sources": [_rel(target, p) for p in [main] + siblings],
            "includes": includes,
            "build": {"mode": "main"},
            "fuzz": dict(DEFAULT_FUZZ), "needs_review": bool(systems),
        }
        if systems:
            spec["needs_review_reasons"] = [
                "目标自带构建系统（" + ", ".join(systems) + "）："
                "草稿按 main 直编，未采用项目真实编译参数"]
        return spec

    raise RuntimeError("cannot autodetect build; write target.yaml manually")


def needs_review_reasons(spec: dict) -> list[str]:
    """草稿里的人工复核理由；无理由时给出占位说明，便于台账统计。"""
    reasons = spec.get("needs_review_reasons") or []
    return [str(r) for r in reasons]


def dump(spec: dict) -> str:
    """输出 YAML（无 PyYAML 时退化为 JSON，仍是合法 YAML）。"""
    data = {k: v for k, v in spec.items() if k != "path"}
    if yaml is not None:
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def write_draft(target: Path, force: bool = False) -> Path:
    target = Path(target).resolve()
    path = target / "target.yaml"
    if path.exists() and not force:
        raise FileExistsError(f"{path} exists; pass --force to overwrite")
    spec = autodetect(target)
    path.write_text(dump(spec), encoding="utf-8")
    return path


def to_build_spec(spec: dict, workdir: Path, *,
                  extra_objs: list[str | Path] | None = None) -> dict:
    """转成 covfuzz.build 的参数；workdir 只决定输出目录。

    extra_objs 传入隔离构建（configure/cmake）产出的静态库时替换 yaml 里的
    extra_objs，避免旧归档和新归档混链。
    """
    build = spec["build"]
    mode = build.get("mode", "api")
    objs = (list(extra_objs) if extra_objs is not None
            else list(build.get("extra_objs", [])))
    out = {
        "workdir": Path(workdir),
        "sources": list(spec.get("sources") or []),
        "includes": list(spec.get("includes") or []),
        "mode": mode,
        "libs": list(build.get("libs", [])),
        "extra_objs": objs,
        "cflags": list(build.get("cflags", [])),
        "out_name": build.get("out", "fuzz_target"),
    }
    if mode == "api":
        if build.get("harness_path"):
            out["harness_path"] = build["harness_path"]
        else:
            out["harness_kind"] = build.get("harness", "cjson")
    return out


# ============================================================ P4 隔离构建
def build_cflags(build: dict | None = None) -> list[str]:
    """构建库用的 CFLAGS：默认 ASAN + trace-pc/trace-cmp（可关），再叠加用户 cflags。"""
    build = build or {}
    flags = list(DEFAULT_BUILD_CFLAGS)
    if build.get("asan", True):
        flags += list(ASAN_CFLAGS)
    if build.get("coverage", True):
        flags += list(COVERAGE_CFLAGS)
    flags += [str(f) for f in build.get("cflags") or []]
    seen: set[str] = set()
    out = []
    for flag in flags:
        if flag in seen:
            continue
        seen.add(flag)
        out.append(flag)
    return out


def source_copy_reason(root: Path, build: dict | None = None) -> str:
    """是否需要把源码树复制到隔离目录：build.copy_source=auto|true|false。

    auto：源树里有 config.status / CMakeCache.txt（已 in-tree 配置）时复制，
    否则直接以只读方式读取原树。
    """
    build = build or {}
    mode = str(build.get("copy_source", "auto")).strip().lower()
    if mode in ("true", "yes", "1", "on"):
        return "build.copy_source=true"
    if mode in ("false", "no", "0", "off"):
        return ""
    if mode != "auto":
        raise ValueError(f"unknown build.copy_source {mode!r}")
    root = Path(root)
    for marker in CONFIGURED_MARKERS:
        if (root / marker).exists():
            return f"source tree already configured ({marker}); out-of-tree build refused"
    return ""


def write_cov_shim(workdir: Path) -> Path:
    """编译 sancov 弱符号垫片（供 configure/cmake 的链接探测）。

    只有目标自带构建系统在构建期链接测试程序时才需要；返回 .a 路径。
    """
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    src = workdir / "cov_shim.c"
    src.write_text(COV_SHIM_C, encoding="utf-8")
    obj = workdir / "cov_shim.o"
    lib = workdir / "libcovshim.a"
    for cmd in (["gcc", "-O1", "-c", str(src), "-o", str(obj)],
                ["ar", "rcs", str(lib), str(obj)]):
        proc = subprocess.run(cmd, cwd=str(workdir), capture_output=True, text=True)
        if proc.returncode != 0:
            raise BuildError("cov shim build failed: " + " ".join(cmd)
                             + "\n" + proc.stderr[-2000:])
    return lib


def _log_write(log_path: Path, title: str, body: str) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(title.rstrip("\n") + "\n" + body.rstrip("\n") + "\n")


def _clip(text: str, limit: int = LOG_STREAM_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return (f"[...truncated {len(text) - limit} chars, tail kept...]\n"
            + text[-limit:])


def _run_step(cmd: list[str], *, cwd: Path, env: dict, log_path: Path,
              iso: dict, writable: list[Path], read_only: list[Path],
              timeout: float, env_names: list[str] | None = None) -> dict:
    """在隔离前缀里执行一条构建命令；日志逐条落盘，返回执行记录。"""
    prefix = isol.prefix_for(iso, *writable, read_only=read_only,
                             workdir=str(cwd), env=env_names or [])
    full = prefix + [str(c) for c in cmd]
    started = time.time()
    proc = subprocess.run(full, cwd=str(cwd), env=env, capture_output=True,
                          text=True, timeout=timeout, start_new_session=True)
    elapsed = round(time.time() - started, 3)
    rec = {"cmd": full, "cwd": str(cwd), "rc": proc.returncode,
           "seconds": elapsed}
    body = [f"$ {' '.join(full)}", f"cwd: {cwd}",
            "env: " + " ".join(f"{k}={env[k]}" for k in sorted(env)
                               if k in ("CC", "CFLAGS", "LIBS", "LDFLAGS",
                                        "TMPDIR", "HOME", "CONFIG_SHELL")),
            f"--- stdout (rc={proc.returncode}, {elapsed}s) ---",
            _clip(proc.stdout or ""),
            "--- stderr ---", _clip(proc.stderr or "")]
    _log_write(log_path, f"=== step: {cmd[0]} ===", "\n".join(body))
    rec["stderr_tail"] = (proc.stderr or "")[-4000:]
    rec["stdout_tail"] = (proc.stdout or "")[-2000:]
    return rec


def collect_archives(builddir: Path, limit: int = ARCHIVE_LIMIT) -> list[Path]:
    """收集构建目录里的静态库（.libs/*.a 与 *.a），顺序确定。

    `.covshim/` 里的 sancov 垫片是构建期辅助库（弱符号），不能进 fuzz 链接。
    """
    builddir = Path(builddir)
    found: list[Path] = []
    seen: set[Path] = set()
    if not builddir.is_dir():
        return found
    for pattern in ("**/.libs/*.a", "**/*.a"):
        for path in sorted(builddir.glob(pattern)):
            if len(found) >= limit:
                return found
            if not path.is_file() or path in seen:
                continue
            if ".covshim" in path.parts:
                continue
            seen.add(path)
            found.append(path)
    return found


def _build_env(build: dict, builddir: Path, cflags: list[str],
               shim: Path | None) -> dict:
    tmpdir = builddir / "tmp"
    tmpdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "CC": str(build.get("cc") or "gcc"),
        "CFLAGS": " ".join(cflags),
        "TMPDIR": str(tmpdir),
        "HOME": str(tmpdir),
        "XDG_CACHE_HOME": str(tmpdir / "cache"),
        "LC_ALL": "C",
    })
    if shim is not None:
        env["LIBS"] = f"-L{shim.parent} -lcovshim"
    if build.get("ldflags"):
        env["LDFLAGS"] = str(build["ldflags"])
    for key in ("configure_env", "build_env"):
        env.update({str(k): str(v) for k, v in (build.get(key) or {}).items()})
    return env


def _commands_for(system: str, spec: dict, builddir: Path, cflags: list[str],
                  jobs: int, shim: Path | None,
                  srcdir: Path | None = None) -> list[list[str]]:
    build = spec.get("build") or {}
    root = Path(srcdir or spec["root"])
    if system == "configure":
        configure = root / CONFIGURE_FILE
        if not configure.is_file():
            raise BuildError(f"configure not found under {root}")
        args = [f"--prefix={builddir / 'prefix'}"]
        if not build.get("shared", False):
            args += ["--disable-shared", "--enable-static"]
        args += [str(a) for a in build.get("configure_args") or []]
        # 隔离构建目录里用绝对路径跑 ./configure（out-of-tree），源码保持只读
        steps = [[str(configure)] + args]
        if build.get("make_targets"):
            steps.append(["make", f"-j{jobs}"] + [str(t) for t in build["make_targets"]])
        else:
            steps.append(["make", f"-j{jobs}"])
        return steps
    if system == "cmake":
        if not shutil.which("cmake"):
            raise BuildError("cmake not found on PATH; install cmake or use "
                             "build.system: configure")
        link_flags = (f"-L{shim.parent} -lcovshim") if shim is not None else ""
        args = ["cmake", "-S", str(root), "-B", str(builddir),
                f"-DCMAKE_C_COMPILER={build.get('cc') or 'gcc'}",
                f"-DCMAKE_C_FLAGS={' '.join(cflags)}",
                "-DCMAKE_BUILD_TYPE=RelWithDebInfo"]
        if not build.get("shared", False):
            args.append("-DBUILD_SHARED_LIBS=OFF")
        if link_flags:
            args.append(f"-DCMAKE_EXE_LINKER_FLAGS={link_flags}")
            args.append(f"-DCMAKE_SHARED_LINKER_FLAGS={link_flags}")
        args += [str(a) for a in build.get("cmake_args") or []]
        steps = [args]
        steps.append(["cmake", "--build", str(builddir), f"-j{jobs}"]
                     + [str(t) for t in build.get("cmake_targets") or []])
        return steps
    raise ValueError(f"not a library build system: {system}")


def build_library(spec: dict, workdir: Path, *, isolation: str = "bwrap",
                  require_isolation: bool = True, jobs: int | None = None,
                  timeout: float = BUILD_TIMEOUT) -> dict:
    """在隔离目录执行目标自带的 configure/cmake，返回归档与落盘日志。

    - 源码只读、构建目录可写：bwrap 用 `--ro-bind / /` + `--bind <builddir>`；
    - 构建脚本属于不可信输入，默认 `isolation="bwrap"`，bwrap 不可用时
      `require_isolation=True` 直接抛错（fail-closed，不静默回落到宿主执行）；
    - 每条命令的 cmd/cwd/env/rc/stdout/stderr 追加写 `<workdir>/build.log`；
    - 任何一步非零退出 → BuildError（带日志路径与 stderr 尾部），不返回空归档。
    """
    root = Path(spec["root"]).resolve()
    system = resolve_build_system(spec)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    log_path = workdir / BUILD_LOG
    jobs = int(jobs or min(8, max(1, os.cpu_count() or 1)))
    build = spec.get("build") or {}
    cflags = build_cflags(build)
    result = {"system": system, "built": False, "ok": False, "root": str(root),
              "builddir": None, "log": str(log_path), "archives": [],
              "cflags": cflags, "commands": [], "isolation": None,
              "seconds": 0.0, "error": None}
    started = time.time()
    _log_write(log_path, f"=== build_library: {system} ===",
               "\n".join([f"root: {root}", f"workdir: {workdir}",
                          f"cflags: {' '.join(cflags)}",
                          f"jobs: {jobs}", f"time: {time.strftime('%F %T')}"]))

    if system in ("main", "api"):
        result.update({"ok": True, "archives": [str(p) for p in prebuilt_objs(root)],
                       "seconds": round(time.time() - started, 3)})
        _log_write(log_path, "=== skip ===",
                   f"system={system}: 直接用 covfuzz.build 编译，无外部构建系统")
        return result

    try:
        iso = isol.resolve(isolation, require=require_isolation)
    except RuntimeError as exc:
        result["error"] = str(exc)
        _log_write(log_path, "=== isolation unavailable ===", str(exc))
        raise BuildError(f"build isolation unavailable: {exc}",
                         result=result) from exc
    result["isolation"] = iso["mode"]

    builddir = workdir / f"build-{system}"
    builddir.mkdir(parents=True, exist_ok=True)
    result["builddir"] = str(builddir)
    srcdir = root
    copy_reason = source_copy_reason(root, build)
    if copy_reason:
        srcdir = workdir / "src"
        if not srcdir.exists():
            shutil.copytree(root, srcdir,
                            ignore=shutil.ignore_patterns(*SOURCE_COPY_IGNORE),
                            symlinks=True)
        _log_write(log_path, "=== source copy ===",
                   f"reason: {copy_reason}\nfrom: {root}\nto: {srcdir}")
    result["source_dir"] = str(srcdir)
    result["source_copied"] = bool(copy_reason)
    shim_dir = builddir / ".covshim"
    shim = write_cov_shim(shim_dir)
    env = _build_env(build, builddir, cflags, shim)
    env_names = ["CC", "CFLAGS", "LIBS", "LDFLAGS", "TMPDIR", "HOME",
                 "XDG_CACHE_HOME", "LC_ALL", "PATH"]
    try:
        steps = _commands_for(system, spec, builddir, cflags, jobs, shim,
                              srcdir=srcdir)
    except BuildError as exc:
        result["error"] = str(exc)
        _log_write(log_path, "=== step setup failed ===", str(exc))
        raise
    try:
        for cmd in steps:
            rec = _run_step(cmd, cwd=builddir, env=env, log_path=log_path,
                            iso=iso, writable=[builddir],
                            read_only=[srcdir],
                            timeout=timeout, env_names=env_names)
            result["commands"].append(rec)
            if rec["rc"] != 0:
                tail = (rec.get("stderr_tail") or "").strip()
                result["error"] = f"{cmd[0]} exited {rec['rc']}"
                raise BuildError(
                    f"{system} build failed: {' '.join(cmd)} rc={rec['rc']}; "
                    f"log={log_path}\n{tail[-2000:]}", result=result)
    except subprocess.TimeoutExpired as exc:
        result["error"] = f"timeout after {timeout}s"
        _log_write(log_path, "=== timeout ===", f"{exc}")
        raise BuildError(f"{system} build timed out after {timeout}s; "
                         f"log={log_path}", result=result) from exc

    archives = collect_archives(builddir)
    result.update({"built": True, "ok": True,
                   "archives": [str(p) for p in archives],
                   "seconds": round(time.time() - started, 3)})
    _log_write(log_path, "=== done ===",
               "\n".join([f"archives ({len(archives)}):"]
                         + [f"  {p}  {p.stat().st_size}B  "
                            f"sha256={_sha256(p)[:16]}" for p in archives])
               + (f"\nseconds: {result['seconds']}" if archives else
                  "\nno *.a produced"))
    return result


def _sha256(path: Path) -> str:
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def autobuild(spec: dict, workdir: Path, **kwargs) -> dict:
    """隔离构建 + 生成可直接喂给 covfuzz.build 的参数。

    返回 {"result": 构建记录, "build_spec": covfuzz.build 关键字}；
    构建产出的 *.a 会替换 yaml 里的 extra_objs。
    """
    workdir = Path(workdir)
    result = build_library(spec, workdir, **kwargs)
    build_spec = to_build_spec(spec, workdir / "fuzz",
                               extra_objs=result["archives"] or None)
    return {"result": result, "build_spec": build_spec}

