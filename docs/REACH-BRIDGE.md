# 静态调用点 → 可触发种子（REACH-BRIDGE）

> 背景：调用点排序只回答「哪里可能出错」，不回答「什么输入才能走到那里」。
> 这条桥补的就是中间一步，且**只用源码**，不读 `error.txt` / `patch.diff` / 官方 PoC。

## 1. 为什么需要它

旧链路：排名 → 直接 fuzz。等价于指望随机变异撞上守卫条件。
典型守卫：`if (size < 8)`、`if (n % 4 != 0) return`、`memcmp(p, "RIFF", 4)`。
撞不上就永远到不了 sink，fuzz 再多也白跑。

新链路：

```text
调用点排序 → 挖守卫（源码）→ 约束 → 最小修复现有种子 → fuzz
                                   ↘ reach_plan.json（预测，事后对账）
```

## 2. 挖什么（`agent/discovery/reach.py`）

| 守卫形态 | 约束 |
|---|---|
| `if (len < N)` / `if (n <= N)` | `min_len` |
| `if (len > N)` / `if (n >= N)` | `max_len` |
| `n % K == 0` | `align` |
| `memcmp(p, "MAGIC", k)` | `magic` |

同类约束取最严一条，每条都带**源码行号**（可回查）。
认不出的条件**不猜**：不产生约束，留给对账阶段报 `unknown`。

## 3. 种子怎么修（最小改动）

顺序：前置魔数 → 截断到 `max_len` → 补齐到 `min_len` → 对齐 → 上限 4096 字节。
每一步都写进 `actions`，可复查这次到底改了什么。

## 4. 输出（`reach_plan.json`）

```json
{"schema": "vulnmap.reach_plan.v1",
 "sites_total": 5, "sites_planned": 3, "seeds_available": 13,
 "with_constraints": 3, "with_repaired": 3, "no_seed": 0,
 "plans": [{"site": {"file": "vuln_parser.c", "line": 16},
             "constraints": [{"kind": "min_len", "value": 8, "line": 10,
                               "evidence": "if (size < 8)"}],
             "seeds": [{"sha256": "…", "repaired": true,
                        "actions": [{"kind": "pad", "to": 8}],
                        "predicted": "repaired"}]}]}
```

## 5. 用

```bash
python3 bin/discover.py <target> --out <dir> --seconds 30 --max-sites 8 --reach
# 产物：<dir>/reach_plan.json
```

## 6. 诚实边界

| 项 | 说明 |
|---|---|
| `predicted` ≠ 命中 | 预测只表示「按源码守卫算，这条种子应该能走到」，命中要以真实崩溃栈/覆盖率为准 |
| 没崩溃 = `unknown` | 不把「没崩」写成「没到」，也不写成「到了」 |
| 读不到源码 | 记 `missing_source`，不产生约束，不猜 |
| 不碰答案 | 约束只从 `target` 下的源码读；`error.txt`/`patch.diff`/官方 PoC 一律不读 |

## 7. 回归（8 项，`tests/test_reach_plan.py`）

守卫挖掘（长度/对齐/魔数）· 无守卫不产生约束 · 修复后满足 · 超长截断 ·
缺源码记 `missing_source` · 记录 `repaired` · 产物落盘 · 无台账报错。
