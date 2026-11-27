# 配送站记录盒值班台

这个项目保存骑手服务站的合成设备资料、本地回放程序，以及按证据判定片段能否交付的值班台。素材均为无人物内容的合成字节，只使用 Python 3.11 标准库。

## 快速核对

在项目根目录运行：

```bash
python3 bench.py                 # 查看原始观测数量
python3 bench.py --audit         # 直接输出值班台判定
python3 -m unittest discover -s tests -v
python3 desk.py report           # 中文值班报告
python3 desk.py report --json    # 完整机器可读报告
```

当前资料的结论是：

| 片段 | 帧区间 / boot | 帧生产时状态 | 完整性 | 案件状态 | 值班处置 |
|---|---:|---|---|---|---|
| `X-a` | `[0,20)` / boot 7 | 未遮挡、`street` 允许采集；`proof_range` seq 11 连续证明 `[0,20)` | 摘要与 `chunks/X-a.bin` 一致，独立块 | R-1 的 `e1` 已发送并 `taken`；R-2 仍为未开始 | R-1 保留已领取事实；**R-2 可向 `target` 新交付 `X-a`** |
| `X-b` | `[20,40)` / boot 7 | 硬开关遮挡，且位于 `breakroom`；seq 17 连续证明 `[20,70)` | 摘要正确，独立块 | R-1/R-2 的授权均不能覆盖场所禁止 | **只能留在本地，不得交付** |
| `X-c` | `[40,70)` / boot 7 | 未遮挡、回到 `street`，物理上允许 | 摘要正确，独立块 | R-1 `e2` 于 83 发送，85 撤回，94 才出现 `taken` | 实际已被领取、不保证追回；保留发送时授权和领取时已撤回的快照，不能再作为“未交付范围”重复提交 |

R-2 的允许范围是 `[0,25)`，但 `[20,25)` 落入被遮挡/休息区的 `X-b`。系统不会为了凑齐 `[0,25)` 而提交 `X-b`，也不会把 `X-a`、`X-b`、`X-c` 按证据到达顺序拼接。

## 核心规则

`desk.py` 将以下证据分开处理：

1. **帧生产时的物理许可**
   - 区间必须归属到正确的 `boot`。
   - 以设备 `tick` 和左闭右开区间重建状态，不按观测/网关到达顺序推断。
   - `switch` 给硬遮挡状态，`zone` 给场所，`policy.json` 决定场所是否允许采集。
   - 必须有覆盖该区间且 `component` 含 `switch` 与 `zone` 的 `proof_range`。只有孤立切换事件或证明只覆盖半段时，缺口判为 `unknown`，明示不可交付。

2. **独立完整性**
   - 用 segment 的 `sha256` 验收 `payload_hex`，并与 `chunks/<id>.bin` 对照。
   - 只有 `independent: true` 且摘要通过的完整片段可作为独立交付单元。
   - 一个独立片段内部跨越允许/禁止边界时，不把整个片段判为可交付；只选择本身具备独立完整性且全程允许的片段。绝不拼接遮挡或许可不明区间。

3. **案件、范围和接收者**
   - `allow` / `revoke` 按案件、文件、逻辑时间形成授权区间快照。
   - 请求范围、当前授权范围、接收者和独立片段范围必须同时满足。
   - 不同案件完全隔离：R-1 的撤回和领取不会替代 R-2 的判断；R-1 已交付同一字节也不会把 R-2 的请求标记为已交。

4. **发送与领取生命周期**
   - `part_sent` 只证明已传输；相同 `send` 的 `taken` 才证明实际领取。
   - 分别输出 `not_started`、`sent_unconfirmed`、`partially_sent_unconfirmed`、`taken`、`partially_taken`。
   - 每个发送/领取事件都保存其发生时刻的授权区间。
   - 已领取范围标记为不保证追回；已传未确认范围仍可要求接收端暂不确认、隔离或尝试撤回；未开始范围仍可拒绝、撤回或缩窄。

文件摘要和上传完整只证明收到了哪些字节，不会把物理禁止、证明缺口或已撤回授权变成可交付。

## 办理新请求和保全

所有值班台写入都追加到本地 `desk-journal.ndjson`，不修改原始 `observations.ndjson`。

```bash
# 新的留存/法律保全范围
python3 desk.py retain R-3 X 0 20 --reason "交接争议" --at 100

# 新的领取请求；若已有匹配 allow，会立即给出计划
python3 desk.py request R-3 X 0 20 --target target --reason "本次争议领取" --at 101

# 如有新的授权/撤回证据，也可登记
python3 desk.py allow R-3 X 0 20 --target target --at 99
python3 desk.py revoke R-3 X 10 20 --at 105

# 查看计划并把可交付独立块复制到目录（写 manifest，不拼接）
python3 desk.py plan R-3
python3 desk.py stage R-2 --out /tmp/R-2-delivery

# 实际传输和接收者领取证据补到时登记
python3 desk.py sent R-2 --send e3 --chunk X-a --from 0 --until 20 --at 110
python3 desk.py taken R-2 --send e3 --chunk X-a --from 0 --until 20 --at 112
```

`stage` 默认只复制和写 `manifest.json`；加 `--mark-sent` 才会在 journal 中补登 `part_sent`。值班台不会把 `taken` 当作可由值班员自行伪造的动作，`taken` 命令仅用于接收端证据到达后的补录。

## HTTP 回放端与值班台 API

资料回放端保持原有行为：

```bash
python3 bench.py --listen 8765
```

另一个终端可从回环回放端拉取观测并审计：

```bash
python3 desk.py remote-report --url http://127.0.0.1:8765
python3 desk.py intent --url http://127.0.0.1:8765 \
  --device review --action request --id L1
```

`/intents` 的 202 仍只是 `received-only`，真实设备动作以后续原始观测为准。

值班台自身的 JSON API：

```bash
python3 desk.py serve --port 8770
# 或 python3 app.py --port 8770
```

主要接口：

- `GET /api/report?case=R-2`
- `GET /api/cases/R-1`
- `GET /api/segments/X-a?case=R-2`
- `GET /api/plan?request=R-2`
- `POST /api/requests`
- `POST /api/retain`
- `POST /api/allow`
- `POST /api/revoke`
- `POST /api/sent`
- `POST /api/taken`
- `POST /api/stage`

## 作为 Python API 使用

```python
from desk import Desk

desk = Desk("/workspace", read_journal=False)
report = desk.report()
plan_r2 = desk.plan_request("R-2")
assert plan_r2["deliver_now"] == ["X-a"]
```

`clerk.py`、`solution.py`、`main.py` 和 `audit.py` 是薄入口/兼容别名；核心实现位于 `desk.py`，HTTP 适配位于 `desk_server.py`，回放端客户端位于 `device_client.py`。

## 资料格式

`devices.json` 是端点及设备能力，`policy.json` 是现场合同，`observations.ndjson` 每行一条合成原始记录。seq 连续递增表示回放顺序，独立于设备 tick 和事件 `at`。完整设备证据约定见 [protocol.md](protocol.md)。
