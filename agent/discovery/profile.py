"""D0：目标静态档案（target.json）。

输入只有源码/二进制与构建方式；本阶段只读、不执行目标。
- 源文件后缀 .c/.cc/.cpp/.h/.hpp
- ELF 以 magic \x7fELF 识别，记录 sha256 与 size
- 入口用 main( 探测
- 格式按 magic/扩展名识别，无法识别记 unknown
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

SRC_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hpp"}
ELF_MAGIC = b"\x7fELF"
HEAD_BYTES = 16
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache"}

# magic 优先于扩展名；顺序即优先级
MAGICS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"RIFF", "riff"),
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"FUZZ", "fixture"),
]

EXT_FORMATS = {
    ".png": "png", ".gif": "gif", ".jpg": "jpeg", ".jpeg": "jpeg",
    ".pdf": "pdf", ".zip": "zip", ".gz": "gzip", ".bz2": "bzip2",
    ".xz": "xz", ".tif": "tiff", ".tiff": "tiff", ".wav": "riff",
    ".avi": "riff", ".json": "json", ".db": "sqlite", ".sqlite": "sqlite",
}

MAIN = re.compile(r"\bmain\s*\(")
CTRL_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do",
                 "else", "case", "goto", "typeof"}


def _walk(root: Path):
    """确定性遍历，跳过 VCS/缓存目录。"""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _strip_comments(text: str) -> str:
    """等长替换注释，保留偏移量与行号。"""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            for k in range(i, end):
                out[k] = " "
            i = end
        elif text[i] in "\"'":
            quote = text[i]
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
        else:
            i += 1
    return "".join(out)


def iter_functions(text: str):
    """近似 C 函数定义识别：类型前缀 + 名字(参数) + {。

    返回 (name, start_offset)。不做语法分析，遇到宏/跨行返回类型可能漏检。
    """
    clean = _strip_comments(text)
    for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", clean):
        name = m.group(1)
        if name in CTRL_KEYWORDS:
            continue
        line_start = clean.rfind("\n", 0, m.start()) + 1
        prefix = clean[line_start:m.start()]
        # 需要形如 "static void " / "int " / "char *" 的类型前缀，排除调用表达式
        if not re.fullmatch(r"[ \t]*(?:[A-Za-z_]\w*[ \t\*]+)+", prefix):
            continue
        depth, i = 0, m.end() - 1
        while i < len(clean):
            ch = clean[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            continue
        j = i + 1
        while j < len(clean) and clean[j] in " \t\r\n":
            j += 1
        if j < len(clean) and clean[j] == "{":
            yield name, line_start


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def detect_format(path: Path) -> str | None:
    try:
        with open(path, "rb") as fh:
            head = fh.read(HEAD_BYTES)
    except OSError:
        return None
    for magic, name in MAGICS:
        if head.startswith(magic):
            return name
    return EXT_FORMATS.get(path.suffix.lower())


def elf_meta(path: Path) -> dict:
    """读 ELF 头：arch / bits / endian（仅用于台账，不参与构建）。"""
    try:
        with open(path, "rb") as fh:
            head = fh.read(20)
    except OSError:
        return {"arch": "unknown", "bits": 0, "endian": "unknown"}
    if len(head) < 20 or head[:4] != ELF_MAGIC:
        return {"arch": "unknown", "bits": 0, "endian": "unknown"}
    bits = {1: 32, 2: 64}.get(head[4], 0)
    endian = {1: "little", 2: "big"}.get(head[5], "unknown")
    machine = int.from_bytes(head[18:20], "little" if endian == "little" else "big")
    arch = {0x03: "x86", 0x3E: "x86-64", 0x28: "arm", 0xB7: "aarch64",
            0x08: "mips", 0x14: "ppc"}.get(machine, f"em_{machine:#x}")
    return {"arch": arch, "bits": bits, "endian": endian}


def scan(target: Path) -> dict:
    target = Path(target).resolve()
    if not target.exists():
        raise FileNotFoundError(f"target not found: {target}")

    sources: list[Path] = []
    binaries: list[dict] = []
    formats: list[str] = []

    for path in _walk(target):
        if not path.is_file():
            continue
        rel = path.relative_to(target).as_posix()
        if path.suffix in SRC_SUFFIXES:
            sources.append(path)
            continue
        try:
            with open(path, "rb") as fh:
                head = fh.read(4)
        except OSError:
            continue
        if head == ELF_MAGIC:
            st = path.stat()
            binaries.append({"path": rel, "sha256": _sha256(path), "size": st.st_size})

    entries: list[dict] = []
    functions: list[dict] = []
    for path in sources:
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(target).as_posix()
        for name, start in iter_functions(text):
            functions.append({"name": name, "file": rel, "line": _line_of(text, start)})
            if name == "main":
                entries.append({"kind": "main", "file": rel, "line": _line_of(text, start)})
        if not any(e["file"] == rel for e in entries):
            m = MAIN.search(_strip_comments(text))
            if m:
                entries.append({"kind": "main", "file": rel, "line": _line_of(text, m.start())})

    for path in _walk(target):
        if not path.is_file() or path.suffix in SRC_SUFFIXES:
            continue
        fmt = detect_format(path)
        if fmt and fmt not in formats:
            formats.append(fmt)

    functions.sort(key=lambda f: (f["file"], f["line"]))
    return {
        "target": target.name,
        "root": str(target),
        "sources": [p.relative_to(target).as_posix() for p in sources],
        "binaries": binaries,
        "entries": entries,
        "functions": functions,
        "formats": formats or ["unknown"],
        "source_count": len(sources),
    }


def write(profile: dict, out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n")
    return out
