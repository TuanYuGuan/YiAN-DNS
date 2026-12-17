# YiANDNS SQLite 数据持久化说明

> 适用版本：v1.1.0-Beta3 起。范围：统计数据、解析日志、操作日志、错误日志、
> 运行日志与慢日志六类数据从内存/JSON/Log 文件迁移至 SQLite，重启不丢失；
> **Zone 区配置不在范围内**，继续使用本地 BIND 文件与目录结构持久化。
>
> **v1.1.0-Beta3 变更**：旧 JSONL 查询日志文件通道（`JsonFileQueryLogStore` /
> `logging.queryLogPath` / `logging.storageType` / `logging.retentionHours`）已整体
> 移除，SQLite `query_logs` 表为解析日志唯一持久化实现；旧字段残留于配置文件时
> 静默忽略（不报错），启动打印
> `[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化`。

## 1. 依赖说明

| 依赖 | 坐标 | 用途 |
| --- | --- | --- |
| SQLite JDBC | `org.xerial:sqlite-jdbc:3.45.3.0` | 唯一新增第三方依赖；官方构建内嵌 win/linux/macos（x86_64/arm64）native 库，fat jar 直接可用 |

模块：新增 reactor 模块 `storage-sqlite`，被 `dns-proxy`（装配）与 `web-admin`（操作日志注入）依赖；
`storage-sqlite` 自身仅依赖 `config`（RetentionMillis/StorageConfig）与 `logging`（QueryLogEntry/QueryLogStore SPI）。

## 2. 数据库与表结构

数据库文件：`<storage.dataDir>/yiandns.db`（默认 `data/yiandns.db`）。
首次启动自动创建：`PRAGMA journal_mode=WAL`、`busy_timeout=5000`、
`auto_vacuum=INCREMENTAL`（旧库升级时自动改属性并一次 `VACUUM` 使其生效），
随后执行 `CREATE TABLE IF NOT EXISTS` 建表与时间戳索引，全部在 Java 代码完成，
**不提供也不依赖任何外部 .sql 脚本**。

| 表 | 列 | 索引 |
| --- | --- | --- |
| `statistics` | `metric_name`(PK) / `metric_value` REAL / `updated_at` | `idx_statistics_updated_at` |
| `query_logs` | `timestamp` / `client_ip` / `domain` / `type` / `rcode` / `elapsed_ms` / `matched_rule`（另含 blocked/cached/upstream/protocol/answers 冗余列供回填） | `idx_query_logs_timestamp` |
| `audit_logs` | `timestamp` / `username` / `client_ip` / `action` / `target` / `details` | `idx_audit_logs_timestamp` |
| `error_logs` | `timestamp` / `level`（WARN/ERROR/FATAL） / `exception_class` / `message` | `idx_error_logs_timestamp` |
| `runtime_logs` | `timestamp` / `event_type` / `message` | `idx_runtime_logs_timestamp` |
| `slow_logs` | `timestamp` / `client_ip` / `domain` / `type` / `elapsed_ms`（只存五个标量，严禁报文对象） | `idx_slow_logs_timestamp` |

> 旧库升级：`audit_logs` 若缺少 `client_ip` 列，启动时用
> `PRAGMA table_info` 检测后 `ALTER TABLE ... ADD COLUMN client_ip TEXT NOT NULL DEFAULT ''`
> 幂等补列，无需手工迁移。

统计指标键约定（`SqlitePersistenceService.KEY_*`）：
`counter:dns.query.total`、`counter:dns.protocol{DOT}`（带标签限定名原样保留）、
`lifetime.failures`、`lifetime.peakCount`（峰值按 max 恢复，不回退）。

## 3. 配置项

```yaml
storage:
  dataDir: data
  statisticsRetention: 30d    # 支持 1h/6h/12h/1d/7d/30d/90d/180d 或自定义（如 36h）
  queryLogRetention: 7d     # 等保二级开启且未显式配置时默认 180d，且不得低于 180d
  auditLogRetention: 90d    # 等保二级开启且未显式配置时默认 180d，且不得低于 180d
```

- 解析器：`com.example.dns.config.RetentionMillis`（`parseToMillis`/`isValid`/`parseOrDefault`）。
- 校验：`ConfigValidator.validateStorage` 对三项做格式校验，非法值启动保存即报错；
  另在 `compliance.level2Enabled=true` 时对 `auditLogRetention` 独立执行 ≥180d 校验
  （后端不依赖前端置灰，直接改配置文件同样会被拒绝）。
- 等保二级审计留存（P0-4）：开关开启且 `auditLogRetention` 未显式配置时生效默认值为
  180d；显式 180d / 360d / 任意自定义 ≥180d 均允许；关闭开关后默认恢复 90d、校验行为
  恢复历史口径，已按 180d 保留的记录不立即回缩，仅在下一次清理时按当前生效阈值执行。
  `storage.queryLogRetention` 不在 P0-4 范围，默认值与校验保持不变。
- 等保二级访问日志留存（P0-7）：`compliance.level2Enabled=true` 时，`queryLogRetention`
  未显式配置默认 180d，显式 <180d 拒绝加载/保存（字段 `storage.queryLogRetention`）；
  关闭合规后未显式配置恢复 7d，已按 180d 留存的记录不立即回缩，下一次清理按关闭态
  阈值执行。`SqlitePersistenceService` 使用动态 `queryLogRetentionMillisSupplier` 与
  `SqliteQueryLogStore.purge` 读取生效值；`auditLogRetention` 的 P0-4 逻辑不变。
- 等保二级审计防删改（P0-5）：`audit_logs` 增加 `prev_hash`/`hash` 列（`ensureColumn`
  幂等补列，旧记录为 NULL）；合规开启时审计写入路径计算 SHA-256 哈希链，并追加写入
  `<dataDir>/audit_trail.log`（append-only，文件失败只 WARN，不影响 SQLite）；
  可选 syslog 转发由 `logging.auditSyslogHost`（空=关闭）与 `logging.auditSyslogPort`
  （默认 514）控制。链校验方法 `AuditLogService#verifyChain`，HTTP 入口
  `GET /api/v1/logs/audit/verify`；启动时全量校验一次。保留期裁剪会刷新链锚点，
  正常过期不会误报断裂。合规开启时 `clear-query-log` 不清 `audit_logs`，清空必须走
  `POST /api/v1/logs/audit/clear`（二次确认 + 双人审批，清空事件自身保留）。
- 审计防删改取证：
  ```bash
  # 校验链完整性（需 MAINTENANCE 权限的 Bearer Token）
  curl -H "Authorization: Bearer <token>" \
       http://127.0.0.1:8080/api/v1/logs/audit/verify
  # 返回 {"intact":true/false,"checked":N,"brokenRecordId":M,"message":"..."}
  # 独立 append-only 留痕文件：<dataDir>/audit_trail.log（每行含 prev_hash/hash）
  ```
- 前端：设置 → 日志设置 → 数据存储 区块三个下拉（含"自定义"小时输入），
  随「保存存储设置」经 `PUT /api/config` 落盘 config.yaml；合规开启时审计留存
  <180d 选项置灰，自定义值保存前强制核验 ≥180d。
- 错误等级阈值 / 慢日志耗时阈值不属于 config.yaml：由「综合日志」页经
  `PUT /api/v1/logs/settings` 修改，后端 `AtomicReference` 立即生效并写入
  `<dataDir>/log-settings.properties`（默认 WARN / 500ms）。
- 时间清理：`error_logs` / `runtime_logs` / `slow_logs` 沿用
  `storage.queryLogRetention` 作为日志类统一保留口径。
- `logging.queryLogPath / storageType / retentionHours / retentionDays` 自
  v1.1.0-Beta3 起为弃用字段：残留时静默忽略、校验不报错，保留时长统一由
  `storage.queryLogRetention` 控制（检测入口 `DnsConfigManager#deprecatedLoggingKeys`）。

## 4. 架构红线与数据流

```
DNS 查询线程 ──(仅内存: LongAdder/环形缓冲/有界队列 offer)──► 后台通道 ──► SQLite
```

| 通道 | 生产者 | 异步桥 | SQLite 写入者 |
| --- | --- | --- | --- |
| 解析日志 | 查询线程 `offer` 进 `QueryLogService` 有界队列 | drainLoop → `SqliteQueryLogStore` 攒批 buffer（v1.1.0-Beta3 起唯一 store，JSONL 通道已移除） | querylog-writer 虚拟线程批量事务 |
| 统计数据 | 热路径 `LongAdder.increment()` | `sqlite-stats-flusher` 虚拟线程每 5 秒读一次内存快照 | UPSERT 合并（无逐查询 I/O） |
| 操作日志 | 管理面线程 `record()` 非阻塞入队（有界 8192，满则计数丢弃） | `audit-log-writer` 虚拟线程 poll+drainTo 批量 | 批量 INSERT 单事务 |
| 错误日志 | 查询/管理线程先比较 `AtomicReference` 阈值，达到才 `record()` 非阻塞入队（有界 8192） | `error-log-writer` 虚拟线程 | 批量 INSERT 单事务 |
| 运行日志 | 启停/监听/热更新事件非阻塞入队 | `runtime-log-writer` 虚拟线程 | 批量 INSERT 单事务 |
| 慢日志 | 查询线程 `maybeRecord`：仅耗时 ≥ 阈值时投递域名/类型/耗时/时间/IP 五个标量 | `slow-log-writer` 虚拟线程 | 批量 INSERT 单事务 |

> 队列满语义：四类日志全部使用 `BlockingQueue.offer`（非阻塞），满则丢弃并累加
> 丢弃计数器，每累计 10000 条打印一次 WARN；任何情况下都不阻塞 DNS 主线程。
> 慢日志严禁把 `DnsRequest`/`DnsResponse`/报文 `ByteBuf` 放入队列。

并发保护（雷区 1）：`SqliteStorage` 单连接 + `ReentrantLock` 包住全部读写，
写操作锁内事务（commit/rollback）；辅以 WAL 与 busy_timeout，杜绝 `SQLITE_BUSY` 冒泡。

启动恢复（雷区 3/重启不丢失）：
1. `restoreStatistics()` 把 statistics 表 seed 回 `InMemoryMetricsRegistry.seedCounter` 与
   `PerformanceMetrics.seedLifetime`（发生在流水线启动前，热路径零竞态）；
2. `QueryLogService.bootstrap(loadRecent(maxEntries))` 回填环形缓冲——重启前最近的
   解析日志在页面上不出现断档（只回填展示缓冲，统计计数唯一来源是 statistics 表，避免双计）。

关闭排空（雷区 2）：`DnsGatewayApplication.close()` 在 queryLog 关闭后调用
`SqlitePersistenceService.close()`，按 queryLog drain → 审计队列 drain → 停循环 →
最终统计快照 → `store.flush` → 断连的顺序执行；服务自身另注册
`sqlite-storage-shutdown` ShutdownHook 兜底（让位主钩子 1.5 秒后自排空），
平缓重启/Ctrl+C/`System.exit` 均不丢数据。

## 5. 定时清理

`sqlite-retention-cleaner` 虚拟线程：启动即清一次，此后每小时执行：

```sql
DELETE FROM query_logs   WHERE timestamp < now - queryLogRetention
DELETE FROM audit_logs   WHERE timestamp < now - auditLogRetention
DELETE FROM statistics   WHERE updated_at < now - statisticsRetention
DELETE FROM error_logs   WHERE timestamp < now - queryLogRetention
DELETE FROM runtime_logs WHERE timestamp < now - queryLogRetention
DELETE FROM slow_logs    WHERE timestamp < now - queryLogRetention

-- 行数硬上限：只保留最新 20000/50000 行，超出部分一次性删除
DELETE FROM error_logs WHERE id <= (
    SELECT id FROM error_logs ORDER BY timestamp DESC, id DESC LIMIT 1 OFFSET 20000);
DELETE FROM slow_logs WHERE id <= (
    SELECT id FROM slow_logs ORDER BY timestamp DESC, id DESC LIMIT 1 OFFSET 50000);

PRAGMA incremental_vacuum;   -- auto_vacuum 不可用时回退 VACUUM
```

> 行数上限 SQL 等价于需求给出的
> `DELETE ... WHERE timestamp < (SELECT timestamp ... LIMIT 1 OFFSET max_rows)`，
> 这里用子查询取到的 `id` 作为删除断点，额外保证同一毫秒内海量记录的顺序稳定；
> 不使用低效的 `NOT IN`。总行数未超上限时子查询返回 NULL，DELETE 不产生任何删除。
> 该机制用于防止「死循环报错 / 慢查询风暴」在保留期内短时间撑爆磁盘。

## 6. REST 接口（新增）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/logs/{type}?from=&to=&keyword=&limit=&offset=` | 综合日志分页查询：`type` = audit/error/runtime/slow；`from/to` 为 epoch 毫秒；默认 50 条、硬上限 500；返回 `{type,items,total,limit,offset}`；SQLite 未启用时 503 |
| GET | `/api/v1/logs/settings` | 读取错误等级阈值、慢日志阈值与 `limits.errorLogs/slowLogs` 行数上限 |
| PUT | `/api/v1/logs/settings` | 动态调整 `errorLogThreshold` / `slowLogThresholdMs`；`AtomicReference` 立即生效并写入 `log-settings.properties` |

审计记录动作（web-admin 埋点）：`LOGIN_SUCCESS` / `LOGIN_FAILED` / `LOGOUT`、
`CONFIG_UPDATE` / `CONFIG_REJECTED` / `CONFIG_PERSIST_FAILED`、
`CLEAR_QUERY_LOG` / `CLEAR_STATS`、`SYSTEM_RESTART` / `SYSTEM_SHUTDOWN`、
`LOG_SETTINGS_UPDATE`。操作日志的 `client_ip` 为独立列（登录/登出/配置修改/清理/系统操作均写入来源 IP）。
「清除统计数据 / 清除保存数据」会同步清空 SQLite 对应表，防止旧累计值重启后复活。

## 7. 降级与失败语义

- 数据库无法打开（文件锁、磁盘、驱动缺失）：打印 `[WARN] SQLite 持久化未启用`，
  系统降级为纯内存模式（查询日志环形缓冲仅供查看，重启即清空），**不阻断 DNS 启动**。
- 运行期单批落盘失败：计入 `statsErrorCount()`，不重试、不影响其它通道。
- 查询日志/操作日志/错误日志/运行日志/慢日志内存队列满：丢弃并计数
  （`droppedByBuffer` 或各服务 `droppedCount()`），每累计 10000 条丢弃打印一次 WARN，
  永不背压生产线程。低于错误等级阈值或未达慢日志阈值的记录不会入队，也不计入丢弃。
- 清理任务单表失败仅告警（`[WARN] SQLite 保留期清理失败`），下一小时重试；
  行数上限与时间保留在同一轮执行，二者互不影响。