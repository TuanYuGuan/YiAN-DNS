/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy.alerts;

import com.example.dns.api.RecordType;
import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.FailuresSnapshot;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.metrics.performance.PerformanceSnapshot;
import com.example.dns.storage.AuditLogService;
import com.example.dns.zone.ZoneData;
import com.example.dns.zone.ZoneManager;
import com.example.dns.zone.ZoneRecord;
import com.example.dns.zone.ZoneView;

import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;


/**
 * P1-13 / P1-9 运维告警检测引擎（解析异常 / 上游失败 / SOA 到期）；
 * P1-15 增补第 4 类检测：限速洪泛（UDP 出口 rate_limited 计数差分）。
 *
 * <p><b>开关口径（P1 全局约束）</b>：仅 {@code compliance.level2Enabled=true} 时检测——
 * {@link #runOnce()} 首行短路，关闭态不检测、不建基线、不上报、不留痕（逐字节回归历史）；
 * 支持运行期热开关。后台单虚拟线程周期驱动（默认 60s），测试直接调用 {@link #runOnce()}。</p>
 *
 * <p><b>主链路零侵入</b>：四类检测的数据源全部为既有无锁读——
 * {@link PerformanceMetrics#snapshot()}（volatile 滑窗快照）、
 * {@link InMemoryMetricsRegistry}（LongAdder 计数器）、{@link ZoneManager#snapshot()}
 * （不可变快照）。本类不在查询路径新增任何计数器/锁/IO；触发时经
 * {@code AuditLogService.record} 既有异步 VIP 队列留痕（非阻塞 offer，
 * 同步可见性由 flushNow/轮询测试处理，绝不拖垮检测线程）。</p>
 *
 * <p><b>上报链路与命名</b>：统一审计 action {@code OPERATIONS_ALERT}（与
 * {@code AUDIT_LOG_CLEAR/AUDIT_LOG_EXPORT} 同为「系统对日志面」族，details 的
 * {@code Type:} 区分三类——P1-8/P1-9 Mode-details 先例）；同时递增
 * {@code dns.alert.triggered{type}} 计数器（Prometheus 侧告警哲学同
 * MetricsController 既有注释口径）。告警记录 operator={@code alert-engine}、
 * client_ip={@code local}（内部来源标识，不与 H5 真实 IP/登录账号混淆）。</p>
 *
 * <p><b>去重（防告警风暴）</b>：键级冷却（{@code type + ':' + target}，默认 30 分钟），
 * 冷却内重复条件不再上报；不复用 H7 登录频控（认证面语义，禁止混用）。
 * 时钟回拨时 {@code now - prev < cooldown} 恒真 → 保守跳过（fail-closed 不重复打扰）。</p>
 */
public final class OperationsAlertService implements AutoCloseable {

    /** 单一来源常量：检测周期（毫秒）。 */
    public static final long DEFAULT_INTERVAL_MS = 60_000L;
    /** 单一来源常量：同键告警冷却窗口（毫秒）。 */
    public static final long DEFAULT_COOLDOWN_MS = 30L * 60_000L;
    /** 单一来源常量：解析异常——窗口失败率阈值。 */
    public static final double DEFAULT_RESOLUTION_FAIL_RATE = 0.20D;
    /** 单一来源常量：解析异常——窗口最小查询样本量（低流量防误报）。 */
    public static final long DEFAULT_RESOLUTION_MIN_WINDOW_QUERIES = 100L;
    /** 单一来源常量：上游失败——差分最小查询样本量。 */
    public static final long DEFAULT_UPSTREAM_MIN_SAMPLE = 50L;
    /** 单一来源常量：上游失败——差分失败率阈值。 */
    public static final double DEFAULT_UPSTREAM_FAIL_RATE = 0.50D;
    /** 单一来源常量：SOA 到期预警提前量（毫秒，7 天）。 */
    public static final long DEFAULT_SOA_ADVANCE_MS = 7L * 24 * 3_600_000L;
    /** 单一来源常量：限速洪泛——窗口最小 rate_limited 增量（告警最低触发量）。 */
    public static final long DEFAULT_RATE_LIMIT_MIN_COUNT = 100L;
    /** 单一来源常量：限速洪泛——窗口最小 total 查询增量（低流量防误报）。 */
    public static final long DEFAULT_RATE_LIMIT_MIN_TOTAL = 200L;
    /** 单一来源常量：限速洪泛——rate_limited 占 total 增量比值阈值。 */
    public static final double DEFAULT_RATE_LIMIT_RATIO = 0.25D;

    /** 统一审计 action（Type/details 区分三类告警）。 */
    public static final String ALERT_ACTION = "OPERATIONS_ALERT";
    /** 告警事件操作者标识（系统组件，非登录账号）。 */
    public static final String ALERT_OPERATOR = "alert-engine";
    /** 告警事件来源标识（内部检测引擎，非网络客户端）。 */
    public static final String ALERT_SOURCE_IP = "local";
    /** 告警触发计数前缀（带 {type} tag，同 dns.upstream.*{server} 风格）。 */
    public static final String ALERT_COUNTER_PREFIX = "dns.alert.triggered";

    private static final String QUERIES_PREFIX = "dns.upstream.queries{";
    private static final String FAILURES_PREFIX = "dns.upstream.failures{";
    /** UDP 出口限速拒绝（与 PerIpRateLimiter.RATE_LIMITED_COUNTER 同名，常量各自单源）。 */
    private static final String RATE_LIMITED_COUNTER = "dns.query.rate_limited";
    /** 查询总量（DnsHandlerPipeline dns.query.total 计数；被限速包不进流水线不计入）。 */
    private static final String QUERY_TOTAL_COUNTER = "dns.query.total";

    private final InMemoryMetricsRegistry registry;
    private final PerformanceMetrics performance;
    private final ZoneManager zoneManager;
    /** 审计 VIP 通道（可为 null：未启用持久化时仅计数，生产合规开启时由 H1 保证非空）。 */
    private final AuditLogService auditLog;
    private final BooleanSupplier level2Enabled;
    /** 时间源（epoch 毫秒，默认墙钟；测试注入步进时钟构造冷却/到期场景）。 */
    private volatile java.util.function.LongSupplier clock = System::currentTimeMillis;

    // 阈值（单一来源常量初始化；setter 仅供测试/装配调整）
    private volatile double resolutionFailRate = DEFAULT_RESOLUTION_FAIL_RATE;
    private volatile long resolutionMinWindowQueries = DEFAULT_RESOLUTION_MIN_WINDOW_QUERIES;
    private volatile long upstreamMinSample = DEFAULT_UPSTREAM_MIN_SAMPLE;
    private volatile double upstreamFailRate = DEFAULT_UPSTREAM_FAIL_RATE;
    private volatile long soaAdvanceMs = DEFAULT_SOA_ADVANCE_MS;
    private volatile long rateLimitMinCount = DEFAULT_RATE_LIMIT_MIN_COUNT;
    private volatile long rateLimitMinTotal = DEFAULT_RATE_LIMIT_MIN_TOTAL;
    private volatile double rateLimitRatio = DEFAULT_RATE_LIMIT_RATIO;
    private volatile long cooldownMs = DEFAULT_COOLDOWN_MS;
    private volatile long intervalMs = DEFAULT_INTERVAL_MS;

    /** 键级冷却：type:target → 上次上报时刻。 */
    private final ConcurrentHashMap<String, Long> lastAlertAtMs = new ConcurrentHashMap<>();
    /** 上游计数器基线：server → {queries, failures} 上次读数（首轮建档不触发）。 */
    private final ConcurrentHashMap<String, long[]> upstreamBaseline = new ConcurrentHashMap<>();
    /** 限速洪泛基线：{rateLimited, total} 上次读数（单键单检测线程，volatile 引用发布）。 */
    private volatile long[] rateLimitBaseline;

    private volatile boolean running;
    private volatile Thread worker;

    public OperationsAlertService(InMemoryMetricsRegistry registry,
                                  PerformanceMetrics performance,
                                  ZoneManager zoneManager,
                                  AuditLogService auditLog,
                                  BooleanSupplier level2Enabled) {
        this.registry = registry;
        this.performance = performance;
        this.zoneManager = zoneManager;
        this.auditLog = auditLog;
        this.level2Enabled = level2Enabled == null ? () -> false : level2Enabled;
    }

    // ==================== 周期线程 ====================

    /** 启动后台检测线程（幂等）。关闭合规开关不退出线程——runOnce 每轮短路，热开即恢复。 */
    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        worker = Thread.ofVirtual().name("ops-alert-engine", 0).start(() -> {
            while (running) {
                try {
                    Thread.sleep(intervalMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (!running) {
                    return;
                }
                try {
                    runOnce();
                } catch (RuntimeException | Error e) {
                    // 检测引擎绝不影响网关：任何异常仅告警并进入下一轮
                    System.err.println("[WARN] 运维告警检测轮次异常: " + e.getClass().getSimpleName());
                }
            }
        });
    }

    @Override
    public void close() {
        running = false;
        Thread current = worker;
        if (current != null) {
            current.interrupt();
            worker = null;
        }
    }

    // ==================== 可注入参数（测试/装配） ====================

    public void setClock(java.util.function.LongSupplier clock) {
        this.clock = java.util.Objects.requireNonNull(clock, "clock");
    }

    public void setIntervalMillis(long intervalMs) {
        this.intervalMs = Math.max(1L, intervalMs);
    }

    public void setCooldownMillis(long cooldownMs) {
        this.cooldownMs = Math.max(0L, cooldownMs);
    }

    public void setResolutionThreshold(double failRate, long minWindowQueries) {
        this.resolutionFailRate = failRate;
        this.resolutionMinWindowQueries = minWindowQueries;
    }

    public void setUpstreamThreshold(double failRate, long minSample) {
        this.upstreamFailRate = failRate;
        this.upstreamMinSample = minSample;
    }

    public void setSoaAdvanceMillis(long advanceMs) {
        this.soaAdvanceMs = Math.max(0L, advanceMs);
    }

    public void setRateLimitThreshold(long minCount, long minTotal, double ratio) {
        this.rateLimitMinCount = Math.max(0L, minCount);
        this.rateLimitMinTotal = Math.max(1L, minTotal);
        this.rateLimitRatio = Math.max(0.0D, ratio);
    }

    // ==================== 单轮检测（可测试直接调用） ====================

    /**
     * 执行一轮四类检测。<b>首行门控（P1 全局约束）</b>：合规关闭时直接返回——
     * 不检测、不建上游/限速基线、不写冷却/计数器/审计，关闭态与历史逐字节一致。
     */
    public void runOnce() {
        if (!level2Enabled.getAsBoolean()) {
            return;
        }
        detectResolutionAnomaly();
        detectUpstreamFailures();
        detectSoaExpiry();
        detectRateLimitFlood();
    }

    /** ① 解析异常：既有三口径滑窗（upstreamTimeoutOrServfail/refused/nxdomain）。 */
    private void detectResolutionAnomaly() {
        PerformanceSnapshot snapshot = performance.snapshot();
        FailuresSnapshot failures = snapshot.failures();
        if (snapshot.totalQueriesInWindow() < resolutionMinWindowQueries
                || failures.total() <= 0) {
            return;   // 最低样本量：启动期/空载不误报
        }
        if (failures.rate() >= resolutionFailRate) {
            fire("resolution-anomaly", "global",
                    String.format(java.util.Locale.ROOT,
                            "Rate: %.2f, WindowQueries: %d, UpstreamServfailOrTimeout: %d,"
                                    + " Refused: %d, Nxdomain: %d, WindowSeconds: %d",
                            failures.rate(), snapshot.totalQueriesInWindow(),
                            failures.upstreamTimeoutOrServfail(), failures.refused(),
                            failures.nxdomain(), failures.windowSeconds()));
        }
    }

    /** ② 上游失败：per-node 计数器差分（Queries/Failures 基线首轮只建档）。 */
    private void detectUpstreamFailures() {
        List<String> counters = List.copyOf(registry.counterNames());
        for (String name : counters) {
            if (!name.startsWith(QUERIES_PREFIX) || !name.endsWith("}")) {
                continue;
            }
            String server = name.substring(QUERIES_PREFIX.length(), name.length() - 1);
            long queries = registry.getCounterValue(name);
            long failures = registry.getCounterValue(FAILURES_PREFIX + server + "}");
            long[] previous = upstreamBaseline.put(server, new long[]{queries, failures});
            if (previous == null) {
                continue;   // 首轮建档：无基线不判增量（重启不误报）
            }
            long deltaQueries = queries - previous[0];
            long deltaFailures = failures - previous[1];
            if (deltaQueries < 0 || deltaFailures < 0) {
                continue;   // clear-stats 重建基线后下一轮再判
            }
            if (deltaQueries >= upstreamMinSample
                    && (double) deltaFailures / deltaQueries >= upstreamFailRate) {
                fire("upstream-failure", server,
                        String.format(java.util.Locale.ROOT,
                                "DeltaQueries: %d, DeltaFailures: %d, FailRate: %.2f",
                                deltaQueries, deltaFailures,
                                (double) deltaFailures / deltaQueries));
            }
        }
    }

    /** ③ SOA 到期：不可变快照遍历（lookup 无锁），mtime+expire 判过期/临期。 */
    private void detectSoaExpiry() {
        long now = clock.getAsLong();
        for (ZoneView view : zoneManager.snapshot().allViews()) {
            for (ZoneData zone : view.zones()) {
                long lastModified = zone.lastModifiedEpochMs();
                if (lastModified <= 0L) {
                    continue;   // 无 mtime 依据：跳过不误报
                }
                long expireSeconds = parseSoaExpire(zone);
                if (expireSeconds <= 0L) {
                    continue;   // 无 SOA/字段非法：交由加载期告警，不重复
                }
                long expiryMs = lastModified + Math.min(expireSeconds,
                        Long.MAX_VALUE / 2L) * 1000L;
                String target = view.name() + "/" + zone.origin();
                if (expiryMs <= now) {
                    fire("soa-expired", target,
                            "ExpireEpochMs: " + expiryMs + ", OverdueMinutes: "
                                    + (now - expiryMs) / 60_000L
                                    + ", SoaExpireSeconds: " + expireSeconds);
                } else if (expiryMs - now <= soaAdvanceMs) {
                    fire("soa-expiring", target,
                            "ExpireEpochMs: " + expiryMs + ", RemainingHours: "
                                    + Math.max(1L, (expiryMs - now) / 3_600_000L)
                                    + ", SoaExpireSeconds: " + expireSeconds);
                }
            }
        }
    }

    /**
     * ④ 限速洪泛（P1-15）：{@code dns.query.rate_limited} 与 {@code dns.query.total}
     * 累计计数差分（与 ② 上游失败差分同构：首轮建档不触发、clear-stats 负差分重建）。
     * rate_limited 在 UDP 出口计数（被拒包不进流水线、不计入 total），比值口径为
     * 「窗口拒绝量 / 窗口进入流水线量」；分母最小样本量防低流量误报。
     * 单键单检测线程（后台 worker），volatile 引用读改写无并发。
     */
    private void detectRateLimitFlood() {
        long rateLimited = registry.getCounterValue(RATE_LIMITED_COUNTER);
        long total = registry.getCounterValue(QUERY_TOTAL_COUNTER);
        long[] previous = rateLimitBaseline;
        rateLimitBaseline = new long[]{rateLimited, total};
        if (previous == null) {
            return;   // 首轮建档：无基线不判增量（重启不误报）
        }
        long deltaRateLimited = rateLimited - previous[0];
        long deltaTotal = total - previous[1];
        if (deltaRateLimited < 0 || deltaTotal < 0) {
            return;   // clear-stats 重建基线后下一轮再判
        }
        if (deltaRateLimited >= rateLimitMinCount
                && deltaTotal >= rateLimitMinTotal
                && (double) deltaRateLimited / deltaTotal >= rateLimitRatio) {
            fire("rate-limit-flood", "global",
                    String.format(java.util.Locale.ROOT,
                            "DeltaRateLimited: %d, DeltaTotal: %d, Ratio: %.2f",
                            deltaRateLimited, deltaTotal,
                            (double) deltaRateLimited / deltaTotal));
        }
    }

    /**
     * 从 SOA rdata 文本解析 expire 秒数。dnsjava rdataToString 顺序：
     * {@code mname rname serial refresh retry expire minimum}（8 token 中第 6 个数字，
     * 即 index=5 起算 serial 后第 3 个数值字段）。缺失/越界/非数字返回 -1（跳过）。
     */
    private static long parseSoaExpire(ZoneData zone) {
        if (!(zone.lookup(zone.origin(), RecordType.SOA) instanceof ZoneData.Found found)) {
            return -1L;
        }
        List<ZoneRecord> records = found.records();
        for (ZoneRecord record : records) {
            if (record.type() != RecordType.SOA || record.value() == null) {
                continue;
            }
            String[] tokens = record.value().trim().split("\\s+");
            if (tokens.length < 7) {
                continue;
            }
            try {
                return Math.max(0L, Long.parseLong(tokens[5]));
            } catch (NumberFormatException e) {
                return -1L;
            }
        }
        return -1L;
    }

    // ==================== 触发（去重 + 双留痕） ====================

    /**
     * 键级冷却去重后触发一次告警：审计事件（既有 VIP 异步链）+ 计数器。
     * 审计通道 null（未启用持久化）时仅计数——检测引擎自身异常绝不上抛。
     */
    private void fire(String type, String target, String detailsWith) {
        long now = clock.getAsLong();
        String key = type + ':' + target;
        Long previous = lastAlertAtMs.get(key);
        if (previous != null && now - previous < cooldownMs) {
            return;   // 冷却中，或时钟回拨（now<prev → 差为负 <cooldown）保守跳过
        }
        lastAlertAtMs.put(key, now);
        String details = "Type: " + type + ", Key: " + key + ", " + detailsWith;
        if (auditLog != null) {
            try {
                auditLog.record(ALERT_OPERATOR, ALERT_SOURCE_IP, ALERT_ACTION, target, details);
            } catch (RuntimeException e) {
                System.err.println("[WARN] 告警审计留痕失败: " + e.getClass().getSimpleName());
            }
        }
        try {
            registry.incrementCounter(ALERT_COUNTER_PREFIX + "{" + type + "}");
        } catch (RuntimeException ignored) {
            // 计数失败不掩盖审计结果
        }
    }
}