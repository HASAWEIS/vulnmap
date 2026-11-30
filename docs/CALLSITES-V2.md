# 危险调用点台账 v2（CALLSITES-V2）

> 一句话：v1 的 12 个函数表在真实 benchmark 上只能覆盖 15% 的根因行，且 `memset`
> 这类直接根因完全缺失。v2 把表扩到 30 个函数、新增"非函数型写点"、把两条线的
> 表合并成一处，并把选点改成"类别保底配额 + 分数补充"。
> **在 `max_sites=8` 下收益被名额吃掉（8→8），`max_sites=12` 才吃得到（8→11）**——
> 这是本次最重要的结论，不粉饰。

---

## 1. 为什么改

`docs/DISCOVERY-V1.md` 的危险函数表只有 12 个：memcpy / memmove / strcpy / strcat /
sprintf / vsprintf / snprintf / malloc / realloc / read / fread / recv。

对 62 条 benchmark 案例的真值 sink 做过逐条比对（`scripts/regress_callsites_v2.py`）：

| 口径 | 数 |
|---|---|
| 真值行**本身**是表内危险调用 | 7 / 46（15%） |
| 真值行 ±60 行内出现表内调用 | 17 / 46（37%，上限估计） |
| 明确漏项 | CG-02（arvo:47101）根因帧就是 `memset`，v1 表里没有 memset |

同时 `agent/stages/locate.py` 有自己的一套 `MEM_SINKS`（含 memset/sscanf/gets/alloca），
与 Discovery 的 `DANGEROUS` 不一致——同一个项目两套危险符号，报告口径无法互认。

---

## 2. 改了什么

### 2.1 表：单一权威 `agent/rules/dangerous.py`

- `TABLE_VERSION = "v2"`，写进 `callsites.json` 的 `table_version` 字段；
- 30 个函数，5 个类别：

| 类别 | 函数（权重） |
|---|---|
| copy | memcpy 3、memmove 3、strcpy 3、strcat 3、strncpy 2、strncat 2、wmemcpy 2、bcopy 2 |
| write | **memset 3**、bzero 2、explicit_bzero 1 |
| format | sprintf 3、vsprintf 3、snprintf 2、vsnprintf 2、sscanf 2、vsscanf 2 |
| alloc | malloc 1、realloc 1、calloc 1、strdup 1、strndup 1、alloca 2 |
| input | read 2、fread 2、recv 2、recvfrom 2、memcmp 1、memchr 1、gets 3 |

- `CWE_OF` 给每个函数一个默认 CWE，`locate` 与报告复用，不再各自维护；
- 形状保持 v1 的 `(category, weight)` 二元组，`for callee, (cat, w) in DANGEROUS.items()`
  与测试里的 `DANGEROUS[callee][1]` 都不用改。

### 2.2 非函数型写点（v2 新增）

`callsites.write_sites()`，Discovery 与平台 `program._sites_from` 共用：

- 数组下标写：`ident[expr] =` / `ident[expr].field =`；
- 指针算术写：`*(expr) =` / `*ident =`；
- 只收**动态**表达式（含标识符）；纯常量下标（`out[4] = 0`）跳过，避免刷爆；
- 跳过声明初始化（`T *p = ...`、`int a[10] = {...}`）与宏定义行；
- 每函数最多 1 个（取第一个），全局写点上限 400，超限置 `write_truncated`；
- 函数归属失败时**保留**该点并标 `owner_unknown=true`（行号仍可信）。

### 2.3 选点：类别保底配额 + 分数补充

`campaign.select_sites()`（`CATEGORY_QUOTA`）：copy 3、format 1、write 1、input 1、alloc 1，
剩余名额按全局 score 补。`random` 臂保持整体随机，不动对照口径。

v1 的全局 score 降序会让新增写点（score 4）挤掉精确的 copy 点；纯轮转又会稀释精确点，
所以用配额兜底。

### 2.4 两条线合并

- `callsites.py` / `program._sites_from` / `locate.MEM_SINKS` / `locate.DANGER_RE`
  全部从 `agent.rules.dangerous` 读数；
- `locate` 的函数体内 sink 搜索顺序改为 `PREFERRED_SINKS`（写优先序），并复用全表正则。

---

## 3. 实测回归（可复跑）

```bash
python3 scripts/regress_callsites_v2.py --json /tmp/callsites-v2.json --md /tmp/callsites-v2.md
```

样本：fixture + 46 条 workspace 案例单文件（真值 sink 取自 `case.json`）。
判据：候选中存在同一行 = exact；±3 行 = near；函数名一致 = func。

| 名额 | v1 命中（记录/去重） | v2 命中（记录/去重） |
|---|---:|---:|
| max_sites=8 | 8 / 8 | 9 / 8 |
| max_sites=12 | 8 / 8 | 13 / **11** |
| max_sites=16 | 8 / 8 | 14 / 12 |

- **v1 加名额毫无收益**（8/8/8）：v1 台账里根本没有那些点；
- **v2 加名额才有收益**（8/11/12）：写点与补表扩展了候选空间；
- `max_sites=8` 时 v2 与 v1 打平——收益被分析名额吃掉，这是必须说清的负结果。
- 12 名额下新增命中：`CG-07 render.c:942`、`S11-CG24 thread_common.c:599`、
  `S16-CG32 mat73.c:625`、`S24 UTF.cc:353`。

台账点总数（同一批 47 个文件）：v1 378 → v2 1714（约 4.5 倍），主要来自写点。

---

## 4. 已知限制（不粉饰）

1. 写点粒度是"函数内第一个动态下标/指针写"，大函数里真值可能在第二个写点；
2. 函数归属靠 `iter_functions`，GM/大括号风格代码会失败（`function="?"`），
   此时写点保留但可达性按 false 计；
3. 常量下标的数组写（`out[8]=0` 越界）会被 `_is_dynamic` 跳过——这是降噪换召回；
4. `max_sites` 默认仍是 8（保持既有证据可比）；要吃到 v2 收益需显式 `--max-sites 12`；
5. 真值判据里的 `near`（±3 行）是宽松口径，本文所有汇总同时给了 exact 与 any；
6. 本回归是**单文件扫描**（避免整树扫描过慢），可达性只在该文件内计算，
   与整仓扫描的可达性不完全等价。

---

## 5. 影响的测试基线

`fixtures/discovery/vuln_parser.c` 的台账由 4 条变 5 条（`memcmp` 入表；`out[4]=0`
是常量下标，未被计入写点）。`tests/test_platform_v2_p1.py` 的 6 处 `== 4`
已更新为 `== 5` 并带注释，`tests/test_discovery.py` 全部通过（75 passed）。

---

## 6. 下一步（未做）

- 把 `max_sites` 的默认值提到 12，或在 `target.yaml` 的 `fuzz` 段支持 `max_sites`；
- 写点按"分支"而不是"函数"取（CG-01 的教训：函数内首个 memcpy 在 fallback 分支）；
- 用回归集的真值分布反校准 `DANGEROUS` 权重（现在仍是 3/2/1 的经验值）。
