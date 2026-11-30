"""危险函数表 v2（唯一权威口径）。

v1 → v2 的三类变更（每一项都有案例依据，见 `docs/CALLSITES-V2.md`）：

1. **补漏**：`memset` 在 v1 完全缺失。CG-02（arvo:47101，binutils `dwarf2dbg.c:693`）
   的 ASAN 根因帧就是 `memset`，v1 台账对该目标扫不到这一行。
   同时补 `calloc` / `strncpy` / `strncat` / `memcmp` / `memchr` / `sscanf` /
   `vsnprintf` / `strdup` / `alloca` / `recvfrom` / `bzero`。
2. **分档**：`memset` 归 `write` 类别（它是"写"本身，不是 copy 的搬运语义），
   权重 3；`calloc` 归 `alloc` 权重 1；`sscanf` 归 `format` 权重 2。
3. **带 CWE**：每个函数带一个默认 CWE，供 `locate` 与报告复用，不再各自维护。

形状保持 v1 的 `(category, weight)` 二元组：调用方 `for callee, (cat, w) in
DANGEROUS.items()` 与测试里的 `DANGEROUS[callee][1]` 都不需要改。
CWE 走独立字典 `CWE_OF`，避免三元组破坏既有解包。
"""
from __future__ import annotations

#: 表版本；写进 `callsites.json` 的 `table_version` 字段，报告可复核是哪一版
TABLE_VERSION = "v2"

#: 危险函数 → (类别, 权重)。类别：copy / write / format / alloc / input
DANGEROUS: dict[str, tuple[str, int]] = {
    # --- copy：长度不受控的搬运/拼接（v1 的 4 个 + v2 新增 4 个）---
    "memcpy": ("copy", 3),
    "memmove": ("copy", 3),
    "strcpy": ("copy", 3),
    "strcat": ("copy", 3),
    "strncpy": ("copy", 2),
    "strncat": ("copy", 2),
    "wmemcpy": ("copy", 2),
    "bcopy": ("copy", 2),
    # --- write：直接写内存（v2 新增；memset 是 CG-02 的根因帧）---
    "memset": ("write", 3),
    "bzero": ("write", 2),
    "explicit_bzero": ("write", 1),
    # --- format：格式化输出/解析（v1 的 3 个 + v2 新增 3 个）---
    "sprintf": ("format", 3),
    "vsprintf": ("format", 3),
    "snprintf": ("format", 2),
    "vsnprintf": ("format", 2),
    "sscanf": ("format", 2),
    "vsscanf": ("format", 2),
    # --- alloc：分配（v1 的 2 个 + v2 新增 4 个）---
    "malloc": ("alloc", 1),
    "realloc": ("alloc", 1),
    "calloc": ("alloc", 1),
    "strdup": ("alloc", 1),
    "strndup": ("alloc", 1),
    "alloca": ("alloc", 2),
    # --- input：外部输入/比较（v1 的 3 个 + v2 新增 4 个）---
    "read": ("input", 2),
    "fread": ("input", 2),
    "recv": ("input", 2),
    "recvfrom": ("input", 2),
    "memcmp": ("input", 1),
    "memchr": ("input", 1),
    "gets": ("input", 3),
}

#: 函数 → 默认 CWE（报告/定位复用；与 `stages/locate.py` 的旧 `MEM_SINKS` 对齐）
CWE_OF: dict[str, str] = {
    "memcpy": "CWE-121", "memmove": "CWE-121", "strcpy": "CWE-121",
    "strcat": "CWE-121", "strncpy": "CWE-121", "strncat": "CWE-121",
    "wmemcpy": "CWE-121", "bcopy": "CWE-121",
    "memset": "CWE-122", "bzero": "CWE-122", "explicit_bzero": "CWE-122",
    "sprintf": "CWE-121", "vsprintf": "CWE-121", "snprintf": "CWE-121",
    "vsnprintf": "CWE-121", "sscanf": "CWE-121", "vsscanf": "CWE-121",
    "malloc": "CWE-190", "realloc": "CWE-190", "calloc": "CWE-190",
    "strdup": "CWE-190", "strndup": "CWE-190", "alloca": "CWE-121",
    "read": "CWE-125", "fread": "CWE-125", "recv": "CWE-125",
    "recvfrom": "CWE-125", "memcmp": "CWE-125", "memchr": "CWE-125",
    "gets": "CWE-121",
}

#: 类别 → 默认 CWE（写点等非函数型 sink 用）
CATEGORY_CWE: dict[str, str] = {
    "copy": "CWE-121",
    "write": "CWE-122",
    "format": "CWE-121",
    "alloc": "CWE-190",
    "input": "CWE-125",
}


def category_of(callee: str) -> str:
    """函数名 → 类别；表外函数返回空串（不猜）。"""
    spec = DANGEROUS.get(str(callee))
    return spec[0] if spec else ""


def weight_of(callee: str, default: int = 0) -> int:
    spec = DANGEROUS.get(str(callee))
    return spec[1] if spec else default


def cwe_of(callee: str, default: str = "CWE-unknown") -> str:
    """函数名 → CWE；表外回退到类别默认，再回退到 default。"""
    name = str(callee)
    if name in CWE_OF:
        return CWE_OF[name]
    cat = category_of(name)
    return CATEGORY_CWE.get(cat, default)
