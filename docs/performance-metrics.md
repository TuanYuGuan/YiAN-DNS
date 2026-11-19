# 首页性能与质量指标说明

本文说明 YiANDNS 首页四个指标卡片的**确切定义、计算窗口、刷新周期与阈值规则**。指标采用三口径并存结构：**启动至今累计/最高值（卡片主值，单调不减）**、**滑动窗口值（失败率与诊断）**与**小时桶（历史折线）**；所有采集均在内存完成，不在查询热路径上做全量排序或落库聚合。

涉及指标：

| 卡片 | 展示示例 | 后端字段 |
|---|---|---|
| 峰值 QPS | `128` | `peakQps.lifetime`（卡片主值）；`peakQps.value` 为最近 1 小时窗口峰值 |
| P50 / P95 延迟 | `3ms / 12ms` | `latency.overall.p50Ms` / `p95Ms` |
| P99 / P999 延迟 | `28ms / 120ms` | `latency.overall.p99Ms` / `p999Ms` |
| 解析失败次数 | `18 (0.0005%)` | `failures.lifetime`（卡片主值）/ `failures.rate` |

接口：`GET /api/metrics/performance`（需 Bearer 鉴权），建议刷新周期 **5 秒**。

---

## 1. 峰值 QPS

### 定义

- **卡片主值 `peakQps.lifetime`**：**服务启动至今**最高的 1 分钟窗口平均 QPS，**单调不减、永不下降**：

```text
lifetimePeak = max(所有历史分钟内 60 个秒桶查询数 / 60)
```

- **诊断字段 `peakQps.value`**：最近 **1 小时**内最高的 1 分钟窗口平均 QPS（高峰滑出 1 小时窗口后会回落，前端不再读取该字段）；
- 不是瞬时 QPS；当前尚未结束的“最近 60 秒”也作为一个窗口参与比较，因此突发尖峰在发生的当下即可被捕获，不需要等到整分钟结束。

### 计算窗口与实现

- 秒级环形缓冲：`43200` 个秒槽（最近 12 小时）；
- 每个秒槽使用 `LongAdder` 计数，跨秒时通过 CAS 替换秒槽对象，查询线程之间不加锁；
- `peakMinuteQps` 只遍历最近 3600 个秒槽（1 小时窗口，60 个分钟窗口取最大）；
- `lifetimePeakQps` 在每次读取时增量扫描整个 12 小时环形缓冲求当前可见峰值，并与 `AtomicLong lifetimePeakCount` CAS 取 max——滑出缓冲的旧峰值由累计计数器永久保留，因此卡片值只升不降；
- 扫描只发生在接口读取（默认 5 秒一次），不在 DNS 查询线程执行。

实现：`com.example.dns.metrics.performance.SlidingQpsWindow`。

### 计数口径

查询进入 `DnsServerHandler.process(...)` 即计一次，包括：

- UDP / TCP / DoT / DoH / DoQ / YiANLink 全部协议；
- 命中缓存、被过滤拦截、上游失败、最终被链路丢弃（Drop）的查询。

预测性虚拟线程闸门在创建虚拟线程之前拒绝的请求不进入消息处理器，因此不计入 QPS 与失败统计。

---

## 2. P50 / P95 / P99 / P999 延迟

### 定义

端到端延迟指：**入口接收 DNS 报文 → 解码 → 请求过滤 → 缓存查询 → 上游解析（如未命中）→ 响应编码完成**的总耗时。

- 使用 `System.nanoTime()` 单调时钟计时，避免系统时间回拨；
- 内部按微秒分桶，接口以毫秒返回（`double`，保留 3 位小数）；
- P50/P95/P99/P999 表示对应百分比的请求耗时不超过该值；
- 计算完全基于分桶直方图，**不保存全量耗时数组，不做全量排序**。

> 计时终点是“响应编码完成”（各协议写入 socket 的前一步）。socket 实际写出耗时通常为微秒级，未纳入统一埋点，以避免侵入六种传输协议的发送实现。

### 窗口与分桶

- **窗口：最近 60 秒**，按秒分桶滚动淘汰；
- 每秒桶内 11 个对数分桶（单位微秒）：

| 桶 | 区间 |
|---|---|
| 0 | `[0, 1ms)` |
| 1 | `[1, 2ms)` |
| 2 | `[2, 3ms)` |
| 3 | `[3, 5ms)` |
| 4 | `[5, 10ms)` |
| 5 | `[10, 20ms)` |
| 6 | `[20, 50ms)` |
| 7 | `[50, 100ms)` |
| 8 | `[100, 200ms)` |
| 9 | `[200, 500ms)` |
| 10 | `[500ms, +∞)` |

- 计算分位数时只累加 `60 × 11` 个桶，复杂度 O(桶数)；
- 目标排名落在桶内时按桶内均匀分布线性插值；
- 最后一桶使用窗口内真实最大耗时作为上界，避免 P99/P999 被截断在 500ms；
- 没有样本时四个分位数均返回 `-1`，前端显示 `—`，与真实的 `0ms` 区分。

实现：`com.example.dns.metrics.performance.SlidingLatencyHistogram`。

### 维度拆分（后端已支持，首页只展示整体）

同一份直方图结构按维度分别维护：

| 维度 | 说明 |
|---|---|
| `overall` | 整体，首页展示 |
| `cacheHit` | 缓存命中 |
| `cacheMiss` | 缓存未命中 |
| `upstream:<host:port>` | 按上游节点拆分；缓存命中不重复计入上游维度 |

接口 `latency.cacheHit`、`latency.cacheMiss`、`latency.upstreams` 已返回全部维度，便于后续下钻；上游维度上限 64 个，超出归入 `upstream:other`，防止异常地址撑大内存。

---

## 3. 解析失败次数

### 定义

解析失败 = **SERVFAIL、REFUSED 或网络层面的异常**，且不属于主动过滤拦截。三类错误码的归属如下：

| 分类 | 字段 | 包含错误码 | 是否计入失败 |
|---|---|---|---|
| 上游超时 / SERVFAIL | `failures.upstreamTimeoutOrServfail` | `UPSTREAM_TIMEOUT`、`UPSTREAM_FAILURE`、`SERVFAIL` | 是 |
| 拒绝解析 | `failures.refused` | `REFUSED` | 是 |
| 域名不存在 | `failures.nxdomain` | `NXDOMAIN` | **否，正常 DNS 业务响应，仅单列观察** |

失败存在三口径，互不替代：

| 字段 | 窗口 | 用途 |
|---|---|---|
| `failures.lifetime` | 启动至今累计（`LongAdder`，单调不减） | **卡片主值**，与 `dns.query.total` 同为累计语义 |
| `failures.total` / `failures.rate` | 最近 60 秒滑动窗口 | 失败率计算与卡片副文本 |
| `failures.currentHour` | 当前自然小时累加（整点重置） | 小时折线（12 小时） |

- `failures.total = upstreamTimeoutOrServfail + refused`；**NXDOMAIN 不参与 total、lifetime 与失败率**；
- 只有 SERVFAIL、REFUSED 与网络层异常（`UPSTREAM_TIMEOUT` / `UPSTREAM_FAILURE`，对应 Socket 超时、连接失败/重置）计入解析失败；
- `FORMERR`、`NOTIMP`、`INTERNAL_ERROR`、`CACHE_ERROR` 不计入解析失败；
- **主动过滤拦截不计入失败**：`BLOCK_NXDOMAIN` 与 `FILTERED` 属于策略行为，不是解析失败；
- 报文解码失败的畸形请求不计入失败，但仍计入 QPS 分母。

### 失败率

```text
failureRate = failures.total / 同窗口（最近 60 秒）总查询数
```

分母与延迟、峰值 QPS 使用同一套秒级窗口，窗口滚动时失败率同步更新。分母为 0 时失败率返回 `0`，不产生 `NaN`。

**一致性保证（修复 100.025% 问题）：**

1. 失败数记录到查询的**入口秒**（`DnsServerHandler.process` 入口调用 `recordQuery()` 返回的 `querySecond`），而不是响应完成秒；
2. 快照时所有窗口共用同一个 `nowSecond`（`PerformanceMetrics.snapshot()` 只读取一次时钟），分母、失败、延迟、峰值 QPS 不会跨秒错位；
3. 失败率在 API 层硬性限制为 `min(1.0, total / totalQueries)`，即使上游传入非法计数也不会超过 100%。

实现：`com.example.dns.metrics.performance.SlidingFailureStats`（60 秒窗口与 lifetime 累计）、`HomeHistoryMetrics`（小时桶）。

---

## 4. 首页第一排历史曲线

接口：`GET /api/metrics/history`（Bearer 鉴权），建议 **30 秒**刷新一次，返回最近 **12 小时**数据：

| 卡片 | 粒度 | 点数 | 口径 |
|---|---|---|---|
| 当前 QPS | 每秒 | 43200 | 该秒实际查询数（QPS） |
| DNS 查询次数 | 每小时 | 12 | 该小时查询量（**不是累计值**） |
| 拦截的 DNS 查询次数 | 每小时 | 12 | 该小时拦截量；**仅黑名单 + 自定义拦截（`BLOCK_NXDOMAIN`）计入** |
| 解析失败次数 | 每小时 | 12 | 该小时失败量（NXDOMAIN 不计） |
| 峰值 QPS | 每小时 | 12 | 该小时内最高 60 秒窗口平均 QPS（不跨小时） |
| 缓存命中率 | 每小时 | 12 | `hits / (hits + misses)`，无样本桶为 `null` |

### 为什么缓存命中率按小时

与其余非实时指标保持一致的“单小时指标”语义：12 个点对应最近 12 个自然小时，整点换槽；当前小时为实时累计，悬停无数据显示该小时 + 0。若需要更细粒度观察，可调整 `HomeHistoryMetrics.CACHE_BUCKET_SECONDS`（当前为 `3600`）。

### 口径与边界

- QPS 秒槽共 43200 个（12 小时）环形覆盖；1 小时窗口峰值与启动至今峰值分别由 `peakMinuteQps` 与 `lifetimePeakQps` 计算。
- 查询量在 `DnsServerHandler.process` 入口计数，包含被拦截、上游失败和畸形报文。
- **拦截量口径**：仅 `BLOCK_NXDOMAIN`（黑名单/自定义拦截）计入；白名单（`Allowed`）、重写（`REWRITE_A/REWRITE_AAAA/CUSTOM_CNAME`）与域名分流（指定上游）均不计入。`ATTR_FILTER_BLOCKED` 只用于抑制缓存命中率统计（过滤命中均不回源），不再表示拦截。
- 缓存命中率只统计真正经过缓存查找的查询：命中记 hit；未命中且响应带上游地址记 miss；被拦截与被重写的查询不计入。
- 缓存整体关闭时命中率为 0%，与首页 KPI 口径一致。
- 小时桶使用 wall clock，前端可直接按 `epochSecond` 生成时间轴。
- 服务启动不足 12 小时时，无数据的桶返回 0（缓存桶返回 `null`），不会伪造历史数据。

---

## 5. 刷新周期与前端展示

- 第二排质量指标：前端每 **5 秒**请求一次 `GET /api/metrics/performance`（响应字段 `refreshIntervalMs = 5000`）；
- 第一排历史曲线：前端每 **30 秒**请求一次 `GET /api/metrics/history`（响应字段 `refreshIntervalMs = 30000`）；
- 后端没有独立后台聚合线程：延迟分位数、1 小时峰值与启动至今峰值在接口读取时聚合，单次开销为 660 次桶累加 + 43200 次秒槽读取（lifetime 峰值增量扫描）；历史接口读取 43200 个秒槽 + 12 × 6 个桶，30 秒一次可忽略；
- 前端仅对 P 值做 45% 权重的指数平滑，首帧直接采用后端值，避免窗口边界的个位数抖动；**峰值 QPS 与失败次数为累计/最高值，直取后端值不做平滑**（平滑会制造“回落”观感）；
- 数值颜色带 0.35 秒过渡动画；
- 无延迟样本显示 `—`。

### 阈值高亮

| 条件 | 颜色 |
|---|---|
| P99 > 80ms | 橙色 `#f59e0b` |
| P999 > 150ms（优先级高于 P99） | 红色 `#ef4444` |
| 解析失败卡 | **固定红色 `#ef4444`**（不再按失败率阈值变色；卡片数字与折线同色） |
| 其余 | 峰值 QPS 蓝、P50/P95 绿、P99/P999 紫 |

失败率显示规则：按百分比保留 4 位小数，极小值使用 6 位小数并去除末尾零；例如 `18 / 3,600,000 = 0.0005%`。

### 清除统计数据

`POST /api/maintenance/clear-stats` 一次性清空三类内存统计，清除后从零重新累计（等价于服务刚启动）：

1. `InMemoryMetricsRegistry`：指标计数器、平均延迟、实时 QPS 桶；
2. `QueryLogService`：24h 累计、小时桶、拦截/缓存/域名排行、缓冲丢弃计数；
3. `PerformanceMetrics`：12 小时秒级 QPS 缓冲与启动至今峰值、60 秒失败窗口与失败 lifetime、延迟直方图（含动态上游维度）、小时历史桶、5 秒实时序列。

不清除的仅为实时状态而非统计：活跃连接数、缓存条目数、上游熔断/RTT（后者由 `POST /api/upstream/reset` 单独重置）。

---

## 6. 接口示例

```json
{
  "capturedAt": 1763472000000,
  "refreshIntervalMs": 5000,
  "latencyWindowSeconds": 60,
  "peakQpsWindowSeconds": 3600,
  "failureWindowSeconds": 60,
  "totalQueriesInWindow": 3600000,
  "latency": {
    "overall": { "p50Ms": 3.2, "p95Ms": 12.4, "p99Ms": 28.1, "p999Ms": 120.3, "samples": 3599000 },
    "cacheHit": { "...": "..." },
    "cacheMiss": { "...": "..." },
    "upstreams": {
      "1.1.1.1:53": { "p50Ms": 8.1, "p95Ms": 30.2, "p99Ms": 80.5, "p999Ms": 210.0, "samples": 180000 }
    }
  },
  "peakQps": { "lifetime": 132.7, "value": 128.4, "windowSeconds": 3600, "minuteWindows": 60 },
  "failures": {
    "total": 16,
    "currentHour": 240,
    "lifetime": 98214,
    "upstreamTimeoutOrServfail": 12,
    "refused": 4,
    "nxdomain": 2,
    "rate": 0.0000044,
    "windowSeconds": 60
  },
  "series": {
    "intervalSeconds": 5,
    "points": [
      { "epochSecond": 1763471970, "qps": 120.4, "p50Ms": 3.1, "p95Ms": 12.0, "p99Ms": 27.8, "p999Ms": 118.0 },
      { "epochSecond": 1763471975, "qps": null, "p50Ms": null, "p95Ms": null, "p99Ms": null, "p999Ms": null }
    ]
  }
}
```

`GET /api/metrics/history`（第一排历史曲线，省略中间数组元素）：

```json
{
  "capturedAt": 1763472000000,
  "windowHours": 12,
  "refreshIntervalMs": 30000,
  "qps": {
    "intervalSeconds": 1,
    "startEpochSecond": 1763428800,
    "endEpochSecond": 1763471999,
    "values": [0, 0, 12, 18]
  },
  "queries": [
    { "epochSecond": 1763439600, "count": 128 },
    { "epochSecond": 1763473200, "count": 256 }
  ],
  "blocked": [
    { "epochSecond": 1763439600, "count": 8 },
    { "epochSecond": 1763473200, "count": 12 }
  ],
  "failures": [
    { "epochSecond": 1763473200, "count": 2 }
  ],
  "peakQps": [
    { "epochSecond": 1763473200, "value": 128.4 }
  ],
  "cacheHitRate": {
    "intervalSeconds": 3600,
    "points": [
      { "epochSecond": 1763470800, "hitRate": 0.82, "hits": 820, "misses": 180 },
      { "epochSecond": 1763474400, "hitRate": null, "hits": 0, "misses": 0 }
    ]
  }
}
```

---

## 7. 热路径开销与边界

每次查询在热路径上只执行：

1. `recordQuery()`：一次秒槽读取 + 一次 `LongAdder.increment`（QPS 12 小时环形缓冲），并返回查询入口秒；同时增加当前小时查询量；
2. `recordLatency(...)`：整体维度一次 `LongAdder.increment`，命中/未命中维度一次，未命中时上游维度一次；
3. `recordFailure(kind, querySecond)`：仅失败查询执行一次秒槽计数 + 一次小时桶计数 + 一次 lifetime 累计；使用入口秒保证与失败率分母同窗口；
4. `recordBlocked()`：仅**黑名单/自定义拦截（`BLOCK_NXDOMAIN`）**时增加当前小时拦截量；
5. `recordCacheAccess(hit, upstreamInvolved)`：命中记小时 hit；未命中且访问上游记 miss；其他情况忽略。

无锁、无 synchronized、无全量集合遍历。秒切换时 CAS 替换秒槽对象，极端跨秒瞬间可能丢弃 1~2 条样本，换取查询线程完全不阻塞。

安全与容量边界：

- 延迟维度内存固定为 `60 × 11` 个 `LongAdder` / 维度，上游维度上限 64；
- QPS 固定 43200 个秒槽（12 小时）；1 小时窗口峰值遍历 3600 秒，启动至今峰值每次读取增量扫描整个 12 小时缓冲并与累计计数器 CAS 取 max（仅管理接口路径）；
- 查询量/拦截量/解析失败/峰值各 12 个小时槽；
- 缓存命中率 12 个小时槽；
- 历史接口响应约 200~300 KB，建议 30 秒刷新；
- 不落库、不写文件、不启动额外线程。

---

## 8. 不修改的既有逻辑

本次改动只新增监控采集与展示模块，**未修改**以下任何既有业务逻辑或数学模型：

- `costEnergy` / `mult(f)` / Softmax / `quantize` / SWRR 调度；
- 积分健康窗口 `b_i`；
- `FrequencyAwareCache` 与频率公式；
- 熔断状态机；
- Netty / 虚拟线程 / 预测性容量闸门；
- 查询流水线、过滤引擎、上游转发策略。

唯一接触查询路径的改动是在 `DnsServerHandler.process(...)` 的入口与出口增加无锁计数调用；上下文对象、响应编码与各协议发送逻辑保持不变。

---

## 9. 验证

- 单元测试：`SlidingLatencyHistogramTest`、`SlidingQpsWindowTest`（含启动至今峰值不随窗口/缓冲淘汰回落）、`PerformanceMetricsTest`（含 lifetime 三口径与清除统计数据归零）、`HomeHistoryMetricsTest`；
- 数据面埋点测试：`DnsServerHandlerPerformanceTest`（成功 / SERVFAIL / NXDOMAIN / 主动拦截计入拦截 / **重写不计入拦截** / 缓存命中率 / 小时拦截量）；
- Web 接口测试：`WebAdminServerTest#performanceEndpointReturnsSlidingWindowSnapshot`（含 `peakQps.lifetime`、`failures.lifetime`）、`#historyEndpointReturnsTwelveHourSeries`、`#maintenanceEndpointsClearQueryLogAndStats`（清除统计数据后首页指标全部归零）；
- 全量回归：`477 tests, 0 failures, 0 errors, 0 skipped`；
- 构建：`powershell -File "F:\AI-Work\DNS-Program Files\build.ps1" -q clean package`；
- 前端：`npm run build`（输出至 `web-admin/src/main/resources/static`）。