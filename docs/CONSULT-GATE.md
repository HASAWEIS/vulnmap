# Agent 介入 fuzz 的正确姿势（CONSULT-GATE）

> 结论：介入点在**停滞与崩溃**，不是每个 epoch、更不是每个输入。

## 1. 为什么不能逐输入介入

| 主体 | 吞吐 | 单价 |
|---|---|---|
| fuzz 执行器 | 每秒数千次执行 | ≈0 |
| 模型咨询 | 每次 ≈2.2 秒（实测 14 次/30.6 秒） | ≈$0.00093/次 |

每个 2 秒 epoch 都问模型，等效吞吐掉到 0.24 epoch/s；而只读 A/B 的结论是
规则 7/10、模型 7/10 —— 同等预算下模型没多抓到东西。

## 2. 闸门规则（`agent/platform/adaptive/session.py`）

```text
trigger = crash      观察里出现候选        → 咨询
        | stall      coverage 增量 <= 0     → 咨询
        | progress   coverage 在增长        → 不咨询（走规则诊断）
        | unknown    覆盖读数缺失            → 咨询（信息不足）
```

- 硬预算：`max_consults`（默认 6），用完记 `consult_budget_exhausted`，不再调用；
- 基线只在**真正咨询那次**推进（`advance=True`），避免“读一次算一次”把停滞判成进展；
- 咨询结果仍只进建议清单，`auto_apply` 恒 `False`。

## 3. 自适应 epoch

```text
stall / unknown → 0.2 秒（短跑，尽快回到观测）
progress        → 1.0 秒（有进展就让 fuzz 多跑一会儿，少打扰）
```

## 4. 可审计

`research.json` 里新增 `consult` 段：

```json
{"mode": "stall_or_crash", "max_consults": 6, "calls": 2,
 "triggers": [{"round": 3, "trigger": "stall", "call": 1}],
 "skipped":  [{"round": 2, "trigger": "progress", "reason": "coverage_increasing"}]}
```

每次真正的模型调用仍走既有账本（`run_id / call_id / params / 请求哈希`）。

## 5. 用法

```bash
python3 bin/platform.py run <task> --max-agent-consults 6      # 默认 6
python3 bin/platform.py run <task> --max-agent-consults 0      # 完全不用模型
```

## 6. 回归（`tests/test_agent_consult_gate.py`，6 项）

覆盖在涨不咨询 · 停滞咨询一次 · 崩溃咨询 · 预算用完停止 · 停滞时 epoch 更短 ·
peek 不推进基线。

## 7. 边界

- 闸门只决定“问不问”，不决定“问什么”；提议内容仍受工具白名单与参数校验约束；
- 覆盖读数缺失时按 `unknown` 咨询一次，**不把缺失当成 0**；
- 本闸门不改变任何漏洞判定，也不写 `verified/confirmed`。
