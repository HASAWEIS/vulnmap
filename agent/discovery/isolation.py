"""OS 级执行隔离：网络/PID 命名空间 + 只读根 + 能力清空 + 资源限制。

默认 auto：优先 bubblewrap（断网 + cap-drop + 只读根 + PID 命名空间），
其次 unshare -rn（用户+网络命名空间 + no_new_privs）；
都不可用时返回 none，调用方可要求 require_isolation 直接失败（fail-closed）。

模式阶梯（硬化项按可用性递减，绝不静默降级为“有网络”的宿主执行）：
- bwrap（默认）：--unshare-net（断网）+ --unshare-pid（PID 命名空间）
  + --die-with-parent（父进程死则沙箱进程随之死，避免孤儿）
  + --cap-drop ALL（清空 capability）+ --ro-bind / /（整根只读）
  + --dev /dev --proc /proc（只读根下补最小可用设备与进程视图）。
  bwrap 自身会设置 PR_SET_NO_NEW_PRIVS，因此 setuid 提权路径也被切断。
- container（显式 `--isolation container` / resolve("container")）：docker 或 podman，
  `run --rm --network none --read-only --cap-drop ALL
   --security-opt no-new-privileges --pids-limit 128 --memory 2g --tmpfs /tmp`
  + 源码/目标只读绑定 + 工作目录可写绑定 + `-w` 固定工作目录。
  隔离器（引擎）或镜像不可用时**明确报错**（RuntimeError 里写清缺什么、怎么补），
  不静默退化到 bwrap/unshare/宿主。镜像用 `DISCOVERY_ISOLATION_IMAGE` 指定。
- unshare：--unshare-net 断网 + 在 exec 前 prctl(PR_SET_NO_NEW_PRIVS, 1)，
  禁止通过 setuid/setcap 程序重新获得权限。
- none：仅宿主执行（网络=host），require_isolation=True 时直接抛错。

容器模式的已知边界：目标二进制在容器内运行，动态依赖（如 libasan）必须由镜像提供，
否则运行期报 “error while loading shared libraries”，日志落盘但不静默；
构建（configure/cmake）在容器里要求镜像自带工具链。

注意：不设 RLIMIT_AS，ASAN 需要巨大虚拟地址空间；只限 CPU、文件大小、fd 数与 core。
容器模式不设 RLIMIT_CPU/NOFILE（那会杀掉 docker 客户端而不是容器），改用
--pids-limit/--memory 与 --tmpfs 的尺寸约束。
"""
from __future__ import annotations

import ctypes
import functools
import os
import resource
import shutil
import subprocess
from pathlib import Path

PR_SET_NO_NEW_PRIVS = 38

# bwrap 硬化前缀：参数顺序无关，bubblewrap 自行排序挂载点；命令必须排在 "--" 之后。
BWRAP_PREFIX = [
    "bwrap",
    "--unshare-net",          # 断网
    "--unshare-pid",          # PID 命名空间
    "--die-with-parent",      # 父进程退出即清理
    "--cap-drop", "ALL",      # 清空 capability
    "--ro-bind", "/", "/",    # 整根只读
    "--dev", "/dev",          # 最小 /dev
    "--proc", "/proc",        # 只读根下的 /proc（--unshare-pid 需要）
]
UNSHARE_PREFIX = ["unshare", "-rn"]

# 容器模式：引擎按顺序探测（docker 优先，podman 兜底）
CONTAINER_ENGINES = ("docker", "podman")
CONTAINER_IMAGE_ENV = "DISCOVERY_ISOLATION_IMAGE"
DEFAULT_CONTAINER_IMAGE = "debian:stable-slim"
CONTAINER_FLAGS = [
    "run", "--rm", "-i",
    "--network", "none",              # 断网
    "--read-only",                    # 根文件系统只读
    "--cap-drop", "ALL",              # 清空 capability
    "--security-opt", "no-new-privileges",
    "--pids-limit", "128",            # 进程数上限（PID 爆炸防护）
    "--memory", "2g",                 # 内存上限（不动 RLIMIT_AS，ASAN 需要大地址空间）
    "--tmpfs", "/tmp:rw,exec,nosuid,nodev",   # 只读根下的临时目录
]


def _probe(cmd: list[str]) -> bool:
    try:
        proc = subprocess.run(cmd + ["true"], capture_output=True, timeout=5)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _info(mode: str, prefix: list[str], network: str, *,
          no_new_privs: bool, cap_drop: bool, ro_root: bool,
          pidns: bool, **extra) -> dict:
    info = {"mode": mode, "prefix": list(prefix), "network": network,
            "no_new_privs": no_new_privs, "cap_drop": cap_drop,
            "ro_root": ro_root, "pidns": pidns}
    info.update(extra)
    return info


def _bwrap_available() -> bool:
    return bool(shutil.which("bwrap")) and _probe(BWRAP_PREFIX)


def _unshare_available() -> bool:
    return bool(shutil.which("unshare")) and _probe(UNSHARE_PREFIX)


# ---------------------------------------------------------------- container
def container_image() -> str:
    """容器镜像：env DISCOVERY_ISOLATION_IMAGE 优先，否则默认基础镜像。"""
    return (os.environ.get(CONTAINER_IMAGE_ENV) or "").strip() or DEFAULT_CONTAINER_IMAGE


def _engine_usable(engine: str) -> bool:
    """引擎可执行且守护进程可达（`version` 能拿到 ServerVersion）。"""
    try:
        proc = subprocess.run([engine, "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and bool(proc.stdout.strip())


@functools.lru_cache(maxsize=1)
def container_engine() -> str | None:
    for engine in CONTAINER_ENGINES:
        if shutil.which(engine) and _engine_usable(engine):
            return engine
    return None


def _image_present(engine: str, image: str) -> bool:
    try:
        proc = subprocess.run([engine, "image", "inspect", image],
                              capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def container_problem() -> str | None:
    """容器模式不可用的原因；可用时返回 None。"""
    engine = container_engine()
    if not engine:
        return ("no container engine available (need docker or podman with a "
                "reachable daemon)")
    image = container_image()
    if not _image_present(engine, image):
        return (f"container image {image!r} not present locally "
                f"(set {CONTAINER_IMAGE_ENV} to an image that exists)")
    return None


def _container_available() -> bool:
    return container_problem() is None


def _container_info() -> dict:
    problem = container_problem()
    if problem:
        raise RuntimeError("container isolation unavailable: " + problem)
    engine = container_engine()
    return _info("container", [engine] + CONTAINER_FLAGS, "none",
                 no_new_privs=True, cap_drop=True, ro_root=True, pidns=True,
                 engine=engine, image=container_image(), container=True)


# ---------------------------------------------------------------- detection
@functools.lru_cache(maxsize=1)
def detect() -> dict:
    # 默认优先硬化更完整的 bwrap（断网 + cap-drop + 只读根 + PID 命名空间）；
    # bwrap 不可用时才退回 unshare（仍断网 + no_new_privs）。
    # container 不参与 auto：它要求本地镜像，属于显式选择。
    if _bwrap_available():
        return _info("bwrap", BWRAP_PREFIX, "none", no_new_privs=True,
                     cap_drop=True, ro_root=True, pidns=True)
    if _unshare_available():
        return _info("unshare", UNSHARE_PREFIX, "none", no_new_privs=True,
                     cap_drop=False, ro_root=False, pidns=False)
    return _info("none", [], "host", no_new_privs=False, cap_drop=False,
                 ro_root=False, pidns=False)


def _fixed(mode: str) -> dict:
    """显式模式；不可用时抛错（不静默降级）。"""
    if mode == "none":
        return _info("none", [], "host", no_new_privs=False, cap_drop=False,
                     ro_root=False, pidns=False)
    if mode == "unshare":
        if not _unshare_available():
            raise RuntimeError("unshare -rn unavailable")
        return _info("unshare", UNSHARE_PREFIX, "none", no_new_privs=True,
                     cap_drop=False, ro_root=False, pidns=False)
    if mode == "bwrap":
        if not _bwrap_available():
            raise RuntimeError("bubblewrap unavailable (or lacks "
                               "--cap-drop/--unshare-pid/--ro-bind support)")
        return _info("bwrap", BWRAP_PREFIX, "none", no_new_privs=True,
                     cap_drop=True, ro_root=True, pidns=True)
    if mode == "container":
        return _container_info()
    raise ValueError(f"unknown isolation mode: {mode}")


MODES = ("auto", "bwrap", "unshare", "container", "none")


def resolve(mode: str = "auto", require: bool = False) -> dict:
    if mode in (None, "", "auto"):
        info = detect()
    else:
        info = _fixed(mode)
    if require and info["mode"] == "none":
        raise RuntimeError("isolation required but unavailable")
    return dict(info)


def _bindable(path, *, writable: bool) -> str:
    """绑定路径白名单：必须是真实存在的文件/目录，且不允许根目录本身。"""
    try:
        resolved = Path(path).resolve()
    except OSError as exc:
        raise ValueError(f"cannot resolve bind path: {path}") from exc
    if resolved == Path("/"):
        kind = "writable bind" if writable else "bind"
        raise ValueError(f"refusing {kind} for root: {resolved}")
    if not resolved.exists():
        raise ValueError(f"refusing bind for missing path: {resolved}")
    if writable and not resolved.is_dir():
        raise ValueError(f"refusing writable bind for non-dir or root: {resolved}")
    return str(resolved)


def prefix_for(info: dict, *writable, read_only=None, workdir=None,
               env=None) -> list[str]:
    """取执行前缀。

    bwrap：只读根下为需要落盘的目录补可写绑定（--bind <dir> <dir>）；
    container：可写目录 -v <p>:<p>:rw、只读路径 -v <p>:<p>:ro、-w 固定工作目录、
      需要透传的变量用 `-e NAME`（值取客户端环境），镜像名放在末尾；
      容器模式的命令**不用** `--` 分隔（`docker run IMAGE cmd`）。
    unshare/none 不需要额外绑定，但仍补 `--` 分隔符。
    """
    mode = info.get("mode")
    prefix = list(info.get("prefix") or [])
    if not prefix:
        return prefix
    if mode == "bwrap":
        for path in writable:
            if path is None:
                continue
            resolved = _bindable(path, writable=True)
            prefix += ["--bind", resolved, resolved]
        # 目标命令排在 "--" 之后，避免后续参数（可能以 - 开头）被当成隔离器选项
        prefix.append("--")
        return prefix
    if mode == "container":
        mounted: list[str] = []
        for path in writable:
            if path is None:
                continue
            resolved = _bindable(path, writable=True)
            if resolved in mounted:
                continue
            mounted.append(resolved)
            prefix += ["-v", f"{resolved}:{resolved}:rw"]
        for path in read_only or ():
            if path is None:
                continue
            resolved = _bindable(path, writable=False)
            # 已被可写绑定覆盖（同路径或其子路径）就跳过，避免重复挂载冲突
            if any(resolved == m or resolved.startswith(m + os.sep) for m in mounted):
                continue
            if resolved in mounted:
                continue
            mounted.append(resolved)
            prefix += ["-v", f"{resolved}:{resolved}:ro"]
        for name in env or ():
            prefix += ["-e", str(name)]
        wd = Path(workdir).resolve() if workdir is not None else (
            Path(writable[0]).resolve() if writable else None)
        if wd is not None:
            prefix += ["-w", str(wd)]
        prefix.append(str(info.get("image") or container_image()))
        return prefix
    # 目标命令排在 "--" 之后，避免后续参数（可能以 - 开头）被当成隔离器选项
    prefix.append("--")
    return prefix


def prctl_no_new_privs() -> None:
    """PR_SET_NO_NEW_PRIVS=1：本进程及其后代禁止通过 setuid/setcap 提权。"""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")


def limits(timeout: float, no_new_privs: bool = False, *,
           container: bool = False):
    """子进程资源上限；不限制虚拟内存（ASAN 需要）。

    no_new_privs=True 时在 exec 前设置 PR_SET_NO_NEW_PRIVS，
    供 unshare 模式补齐 bwrap 默认具备的硬化项。
    container=True 时只 setsid + core=0：RLIMIT_CPU/NOFILE 作用于 docker 客户端，
    会先杀客户端而留下容器，资源上限改由容器的 --pids-limit/--memory 承担。
    """
    cpu = max(1, int(timeout) + 2)

    def _apply() -> None:
        os.setsid()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if container:
            return
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
        if no_new_privs:
            prctl_no_new_privs()

    return _apply


def preexec(info: dict, timeout: float):
    """按隔离信息选择 preexec。

    unshare 模式补 no_new_privs（bwrap 自己已设置，容器由 --security-opt 设置）；
    容器模式不设 CPU/NOFILE 上限（见 limits 的说明）。
    """
    mode = info.get("mode")
    if mode == "container":
        return limits(timeout, container=True)
    return limits(timeout, no_new_privs=bool(info.get("no_new_privs"))
                  and mode != "bwrap")
