"""Discovery 台账：SQLite 表结构（按方案预留，一次建库，多次写入）。"""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaign (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    "commit" TEXT,
    build_flags TEXT,
    budget TEXT,
    status TEXT,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS binary (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign TEXT NOT NULL,
    path TEXT,
    sha256 TEXT,
    arch TEXT,
    bits INTEGER,
    endian TEXT
);
CREATE TABLE IF NOT EXISTS call_site (
    id TEXT PRIMARY KEY,
    campaign TEXT NOT NULL,
    function TEXT,
    file TEXT,
    line INTEGER,
    callee TEXT,
    score REAL,
    status TEXT
);
CREATE TABLE IF NOT EXISTS candidate (
    id TEXT PRIMARY KEY,
    call_site TEXT,
    input_sha256 TEXT,
    crash_type TEXT,
    stack_hash TEXT,
    log_path TEXT
);
CREATE TABLE IF NOT EXISTS review (
    id TEXT PRIMARY KEY,
    candidate TEXT,
    verdict TEXT,
    root_cause TEXT,
    reproducible INTEGER,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS finding (
    id TEXT PRIMARY KEY,
    review TEXT,
    severity TEXT,
    cwe TEXT,
    report_path TEXT
);
CREATE TABLE IF NOT EXISTS coverage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign TEXT,
    stage TEXT,
    planned INTEGER,
    covered INTEGER,
    uncovered INTEGER
);
"""


def connect(path: Path) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def record(conn: sqlite3.Connection, campaign: str, *, target: str, commit: str,
           build_flags: str, budget: str, status: str, created_at: str,
           binaries: list[dict], sites: list[dict], triages: list[dict],
           coverage_rows: list[dict], reviews: list[dict] | None = None) -> None:
    """写一次 campaign 的全部台账；id 确定性生成，重复跑覆盖同一条。"""
    conn.execute("DELETE FROM campaign WHERE id = ?", (campaign,))
    conn.execute('INSERT INTO campaign (id,target,"commit",build_flags,budget,status,created_at)'
                 " VALUES (?,?,?,?,?,?,?)",
                 (campaign, target, commit, build_flags, budget, status, created_at))
    for table in ("binary", "call_site", "coverage"):
        conn.execute(f"DELETE FROM {table} WHERE campaign = ?", (campaign,))
    for table in ("candidate", "review", "finding"):
        conn.execute(f"DELETE FROM {table} WHERE id LIKE ?", (campaign + ":%",))

    for i, b in enumerate(binaries):
        conn.execute("INSERT INTO binary (campaign,path,sha256,arch,bits,endian)"
                     " VALUES (?,?,?,?,?,?)",
                     (campaign, b.get("path"), b.get("sha256"), b.get("arch"),
                      b.get("bits", 0), b.get("endian")))

    for s in sites:
        conn.execute("INSERT OR REPLACE INTO call_site"
                     " (id,campaign,function,file,line,callee,score,status)"
                     " VALUES (?,?,?,?,?,?,?,?)",
                     (f"{campaign}:{s['id']}", campaign, s.get("function"),
                      s.get("file"), s.get("line"), s.get("callee"),
                      s.get("score"), s.get("status")))

    for t in triages:
        digest = t.get("input_sha256") or "unknown"
        cand_id = f"{campaign}:{t.get('stack_hash', digest)}"
        conn.execute("INSERT OR REPLACE INTO candidate"
                     " (id,call_site,input_sha256,crash_type,stack_hash,log_path)"
                     " VALUES (?,?,?,?,?,?)",
                     (cand_id, t.get("call_site"), digest, t.get("crash_type"),
                      t.get("stack_hash"), t.get("log_path")))
        review_id = f"{cand_id}:review"
        conn.execute("INSERT OR REPLACE INTO review"
                     " (id,candidate,verdict,root_cause,reproducible,notes)"
                     " VALUES (?,?,?,?,?,?)",
                     (review_id, cand_id, t.get("verdict"),
                      f"{t.get('crash_type')} {t.get('function')} "
                      f"{t.get('file')}:{t.get('line')}",
                      int(t.get("reproduced") or 0), t.get("reason")))
        conn.execute("INSERT OR REPLACE INTO finding"
                     " (id,review,severity,cwe,report_path)"
                     " VALUES (?,?,?,?,?)",
                     (f"{review_id}:finding", review_id, "unassigned", "",
                      "report.json"))
        conn.execute("UPDATE candidate SET call_site = ? WHERE id = ? AND call_site IS NULL",
                     (t.get("call_site"), cand_id))

    # D3.5 复核结论覆盖到 review 行：台账里的 verdict 必须与 reviews.json 一致，
    # 否则同一份 campaign.json 会同时出现两个互相矛盾的 confirmed 数字。
    for rv in reviews or []:
        key = rv.get("stack_hash") or rv.get("candidate")
        if not key:
            continue
        cand_id = f"{campaign}:{key}"
        review_id = f"{cand_id}:review"
        notes = str(rv.get("reason") or "")
        if rv.get("llm") is True:
            notes = f"[llm:{rv.get('llm_verdict')}] {notes}"
        conn.execute("UPDATE review SET verdict = ?, notes = ?"
                     " WHERE id = ? AND candidate = ?",
                     (rv.get("verdict"), notes, review_id, cand_id))

    for row in coverage_rows:
        conn.execute("INSERT INTO coverage (campaign,stage,planned,covered,uncovered)"
                     " VALUES (?,?,?,?,?)",
                     (campaign, row.get("stage"), row.get("planned", 0),
                      row.get("covered", 0), row.get("uncovered", 0)))
    conn.commit()


def summary(conn: sqlite3.Connection, campaign: str) -> dict:
    cur = conn.cursor()
    out = {"campaign": campaign}
    for table in ("binary", "call_site", "candidate", "review", "finding", "coverage"):
        col = "campaign" if table in ("binary", "call_site", "coverage") else "id"
        if table in ("binary", "call_site", "coverage"):
            cur.execute(f"SELECT COUNT(*) FROM {table} WHERE campaign = ?", (campaign,))
        else:
            cur.execute(f"SELECT COUNT(*) FROM {table} WHERE id LIKE ?", (campaign + "%",))
        out[table] = cur.fetchone()[0]
    return out
