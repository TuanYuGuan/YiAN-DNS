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

package com.example.dns.proxy;

import com.example.dns.metrics.InMemoryMetricsRegistry;
import com.example.dns.metrics.performance.PerformanceMetrics;
import com.example.dns.metrics.performance.PerformanceSnapshot;
import com.example.dns.proxy.alerts.OperationsAlertService;
import com.example.dns.storage.AuditLogRecord;
import com.example.dns.storage.AuditLogService;
import com.example.dns.storage.SqlitePersistenceService;
import com.example.dns.zone.ReloadableZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-13 / P1-9：运维告警能力（解析异常 / 上游失败 / SOA 到期 / 限速洪泛，仅 level2=true 生效）。
 * <ol>
 *   <li>四类触发均以既有只读指标为源（PerformanceMetrics 三口径、upstream 计数器差分、
 *       ZoneSnapshot SOA rdata + 文件 mtime、rate_limited/total 计数差分）；</li>
 *   <li>键级冷却去重（时钟前进重触发、回拨 fail-closed 不重复）；</li>
 *   <li>留痕双通道：审计 OPERATIONS_ALERT（Type: details 区分）+ dns.alert.triggered{type}；</li>
 *   <li>合规关闭：不检测/不上报/不建基线（关闭期间计数器/审计零变化）；</li>
 *   <li>SOA 解析防御类：无 SOA/字段不足/expire 非法静默跳过（不误报）。</li>
 * </ol>
 */
class OperationsAlertTest {

    @TempDir
    Path tempDir;

    private InMemoryMetricsRegistry registry;
    private PerformanceMetrics performance;
    private SqlitePersistenceService persistence;
    private AtomicBoolean level2;
    private AtomicLong clock;
    private ReloadableZoneManager zoneManager;
    private OperationsAlertService service;

    @BeforeEach
    void setUp() {
        registry = new InMemoryMetricsRegistry();
        level2 = new AtomicBoolean(true);
        clock = new AtomicLong(System.currentTimeMillis());
        // 确定性夹具（P1-13 教训：全量共跑时真实时钟跨窗口滑动导致桶漂移）——
        // 注入 fake nano 时钟使 PerformanceMetrics 全部事件落在同一窗口秒，
        // 判定与时序无关；epoch 时钟同样走注入值（冷却/回拨用例可移动）。
        // （PerformanceMetrics 本有可注入时钟构造 :70/:78，生产默认路径不受影响）
        AtomicLong fakeNanos = new AtomicLong();
        performance = new PerformanceMetrics(fakeNanos::get, clock::get);
    }

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
            service = null;
        }
        if (zoneManager != null) {
            zoneManager.close();
            zoneManager = null;
        }
        if (persistence != null) {
            persistence.close();
            persistence = null;
        }
    }

    private void wirePersistence() throws Exception {
        persistence = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("alert.db"))
                .cleanupOnStartup(false)
                .open();
    }

    /** 空 ZoneManager（非 SOA 用例不建 zones 目录时的安全替身）。 */
    private static final com.example.dns.zone.ZoneManager EMPTY_ZONES =
            new com.example.dns.zone.ZoneManager() {
                @Override
                public void reload() {
                }

                @Override
                public com.example.dns.zone.ZoneSnapshot snapshot() {
                    return com.example.dns.zone.ZoneSnapshot.empty();
                }

                @Override
                public Path zonesDirectory() {
                    return Path.of("unused");
                }

                @Override
                public boolean watching() {
                    return false;
                }

                @Override
                public void startWatching() {
                }

                @Override
                public void close() {
                }
            };

    private void wireService(AuditLogService auditLog) {
        service = new OperationsAlertService(registry, performance,
                zoneManager == null ? EMPTY_ZONES : zoneManager,
                auditLog, level2::get);
        service.setClock(clock::get);
        service.setCooldownMillis(1_800_000L);   // 30min
    }

    /** 写 zone 文件并返回（可再 setLastModified）。 */
    private Path writeZoneFile(Path viewDir, String fileName, String soaExpireSeconds,
                               boolean withSoa) throws IOException {
        Files.createDirectories(viewDir);
        String zoneName = fileName.replace('_', '.');
        StringBuilder content = new StringBuilder();
        content.append("$ORIGIN ").append(zoneName).append("\n$TTL 3600\n");
        if (withSoa) {
            content.append("@ IN SOA ns1.").append(zoneName)
                    .append(" admin.").append(zoneName)
                    .append(" 2026010101 3600 900 ").append(soaExpireSeconds)
                    .append(" 86400\n");
        }
        content.append("@ IN A 192.0.2.1\n");
        Path file = viewDir.resolve(fileName + ".zone");
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return file;
    }

    private void loadZones() {
        zoneManager = new ReloadableZoneManager(tempDir.resolve("zones"));
        zoneManager.reload();
    }

    private List<AuditLogRecord> alerts() throws Exception {
        // 可见性轮询（P1-13 Javadoc 契约「同步可见性由 flushNow/轮询测试处理」）：
        // flushNow 与后台 drainLoop 的 poll→writeBatch 提交存在竞态窗口（条目已被
        // poll 拿走但尚未落库时，单次 flushNow+立即读会读到未提交状态）——
        // 连续两轮读到相同列表即视为提交稳定；空列表两轮皆空同样快速收敛。
        List<AuditLogRecord> previous = null;
        long deadline = System.currentTimeMillis() + 2_000L;
        while (true) {
            persistence.auditLog().flushNow();
            List<AuditLogRecord> rows = persistence.auditLog().recent(300).stream()
                    .filter(r -> OperationsAlertService.ALERT_ACTION.equals(r.action()))
                    .toList();
            if (previous != null && rows.equals(previous)) {
                return rows;
            }
            previous = rows;
            if (System.currentTimeMillis() >= deadline) {
                return rows;   // 2s 兜底（正常 1~2 轮即收敛）
            }
            Thread.sleep(20);
        }
    }

    private long alertCounter(String type) {
        return registry.getCounterValue("dns.alert.triggered{" + type + "}");
    }

    // ===================== ① 解析异常 =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("解析异常：窗口失败率达标触发 OPERATIONS_ALERT + Type 明细 + 计数")
    void resolutionAnomalyAlertFires() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        for (int i = 0; i < 120; i++) {
            performance.recordQuery();
            if (i < 30) {
                performance.recordFailure(
                        com.example.dns.metrics.performance.FailureKind.UPSTREAM);
            }
        }
        service.runOnce();
        List<AuditLogRecord> fired = alerts();
        PerformanceSnapshot dbg = performance.snapshot();
        assertEquals(1, fired.size(),
                "应恰触发一条解析异常告警；诊断: totalQueriesInWindow="
                        + dbg.totalQueriesInWindow() + ", rate=" + dbg.failures().rate()
                        + ", failuresTotal=" + dbg.failures().total()
                        + ", upstream=" + dbg.failures().upstreamTimeoutOrServfail()
                        + ", refused=" + dbg.failures().refused());
        AuditLogRecord alert = fired.get(0);
        assertEquals(OperationsAlertService.ALERT_OPERATOR, alert.username(),
                "操作者必须为系统标识 alert-engine（不伪造登录账号）");
        assertEquals(OperationsAlertService.ALERT_SOURCE_IP, alert.clientIp());
        assertTrue(alert.details().contains("Type: resolution-anomaly"), alert.details());
        assertTrue(alert.details().contains("Rate: 0.25"), alert.details());
        assertTrue(alert.details().contains("UpstreamServfailOrTimeout: 30"), alert.details());
        assertEquals(1, alertCounter("resolution-anomaly"));
    }

    // ===================== ② 上游失败（per-node 差分） =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("上游失败：首轮建档不报；差分达标按节点触发；健康节点不误报")
    void upstreamFailurePerNodeDeltaAlerts() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        service.setUpstreamThreshold(0.5, 20);
        String badNode = "1.1.1.1:53";
        String goodNode = "8.8.8.8:53";
        bump(badNode, 200, 10);
        bump(goodNode, 100, 2);
        service.runOnce();   // 首轮建档
        assertEquals(0, alerts().size(), "首轮只建档不得触发");
        bump(badNode, 60, 35);   // 增量 60 查询 35 失败 = 58% ≥ 50%
        bump(goodNode, 30, 1);   // 增量失败率 3%
        service.runOnce();
        List<AuditLogRecord> fired = alerts();
        assertEquals(1, fired.size(), "只有劣化节点触发: " + describe(fired));
        assertTrue(fired.get(0).details().contains("Type: upstream-failure"));
        assertEquals(badNode, fired.get(0).target(), "target 必须是节点地址");
        assertEquals(0, alertCounter("upstream-failure") - 1, "计数恰好一次");
        assertFalse(describe(fired).contains(goodNode), "健康节点不得误报");
    }

    private void bump(String node, long queries, long failures) {
        for (int i = 0; i < queries; i++) {
            registry.incrementCounter("dns.upstream.queries{" + node + "}");
        }
        for (int i = 0; i < failures; i++) {
            registry.incrementCounter("dns.upstream.failures{" + node + "}");
        }
    }

    private static String describe(List<AuditLogRecord> rows) {
        StringBuilder sb = new StringBuilder();
        for (AuditLogRecord row : rows) {
            sb.append(row.action()).append('|').append(row.target()).append('|')
                    .append(row.details()).append('\n');
        }
        return sb.toString();
    }

    // ===================== ③ SOA 到期 =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("SOA：过期 soa-expired、剩余≤7天 soa-expiring、新鲜与无 SOA/非法字段不报")
    void soaExpiryAlertsAndDefensiveSkips() throws Exception {
        wirePersistence();
        Path defaultView = tempDir.resolve("zones/default");
        long dayMs = 24L * 3_600_000L;
        // expired：expire=7d(604800s)，mtime 8 天前 → 已过期
        Path expired = writeZoneFile(defaultView, "a_example.com", "604800", true);
        Files.setLastModifiedTime(expired, FileTime.fromMillis(clock.get() - 8 * dayMs));
        // expiring：expire=28d(2419200s)，mtime 27 天前 → 剩 1 天 ≤7 天
        Path soon = writeZoneFile(defaultView, "b_example.com", "2419200", true);
        Files.setLastModifiedTime(soon, FileTime.fromMillis(clock.get() - 27 * dayMs));
        // fresh：expire=28d，mtime 现在 → 不报
        writeZoneFile(defaultView, "c_example.com", "2419200", true);
        // 无 SOA：跳过不误报（加载期 problems 已另行处理）
        writeZoneFile(defaultView, "d_example.com", "0", false);
        // SOA 字段不足（解析为 problems）→ 跳过
        Path malformed = defaultView.resolve("e_example.com.zone");
        Files.writeString(malformed, "$ORIGIN e.example.\n$TTL 3600\n@ IN SOA ns1 admin\n",
                StandardCharsets.UTF_8);
        loadZones();
        wireService(persistence.auditLog());

        service.runOnce();
        List<AuditLogRecord> fired = alerts();
        assertEquals(2, fired.size(), "应恰好两类到期告警（过期+临期），防御跳过不误报: "
                + describe(fired));
        long expiredCount = fired.stream()
                .filter(r -> r.details().contains("Type: soa-expired")).count();
        long soonCount = fired.stream()
                .filter(r -> r.details().contains("Type: soa-expiring")).count();
        assertEquals(1, expiredCount);
        assertEquals(1, soonCount);
        assertTrue(describe(fired).contains("default/a.example."), describe(fired));
        assertTrue(describe(fired).contains("default/b.example."), describe(fired));
        assertFalse(describe(fired).contains("c_example"), "新鲜 zone 不得告警");
        assertFalse(describe(fired).contains("d.example"), "无 SOA zone 不得告警");
        assertFalse(describe(fired).contains("e.example"), "非法 SOA 形态不得告警");
    }

    // ===================== ④ 冷却去重与回拨 =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("冷却：同键 30min 内只报一次；时钟前进过冷却再报；回拨 fail-closed 不重复")
    void cooldownDedupAndRewindFailClosed() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        triggerResolutionAnomaly();
        service.runOnce();
        service.runOnce();   // 同键冷却内
        assertEquals(1, alerts().size(), "冷却内重复触发必须去重");
        assertEquals(1, alertCounter("resolution-anomaly"));
        clock.addAndGet(1_800_001L);   // 越过冷却窗口
        service.runOnce();
        assertEquals(2, alerts().size(), "冷却期满后持续劣化必须再提醒");
        clock.addAndGet(-600_000L);    // 回拨 10 分钟：now-prev<0<cooldown → 保守跳过
        service.runOnce();
        assertEquals(2, alerts().size(), "时钟回拨不得造成重复告警（fail-closed）");
    }

    // ===================== ⑤ 合规关闭回归（全局约束） =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("合规关：不检测/不建基线/不上报/不留痕；热开后恢复检测")
    void level2OffKeepsHistoricalSilence() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        level2.set(false);
        triggerResolutionAnomaly();                      // 指标已满足触发条件
        bump("1.1.1.1:53", 200, 100);
        bumpRateLimit(200, 400);                         // 关闭期计数注入：验证第 4 检测器同样不读不建档
        service.runOnce();
        service.runOnce();                               // 若关闭期建了基线，热开首轮即会误报
        assertEquals(0, alerts().size(), "关闭期不得产生任何 OPERATIONS_ALERT");
        assertEquals(0, alertCounter("resolution-anomaly"));
        assertEquals(0, alertCounter("upstream-failure"));
        assertEquals(0, alertCounter("rate-limit-flood"));
        level2.set(true);
        service.runOnce();   // 开启首轮（上游/限速基线建档轮；解析异常无冷却可报）
        assertTrue(alerts().stream().anyMatch(r ->
                        r.details().contains("Type: resolution-anomaly")),
                "热开合规后必须恢复检测");
        assertEquals(0, alertCounter("rate-limit-flood"),
                "热开首轮仅建档（基线=关闭期累计值），不得触发限速告警");
    }

    // ===================== ⑥ 审计通道缺位降级 =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("auditLog=null：仅计数不抛异常（检测不因缺审计通道崩溃）")
    void auditChannelMissingDegradesToCounterOnly() {
        wireService(null);
        triggerResolutionAnomaly();
        service.runOnce();   // 不得抛异常
        assertEquals(1, alertCounter("resolution-anomaly"),
                "缺审计通道时计数留痕仍生效");
    }

    private void triggerResolutionAnomaly() {
        for (int i = 0; i < 120; i++) {
            performance.recordQuery();
            if (i < 30) {
                performance.recordFailure(
                        com.example.dns.metrics.performance.FailureKind.UPSTREAM);
            }
        }
    }

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("空载/低样本：启动期零流量与样本不足不触发（防误报双保险）")
    void lowTrafficNeverFires() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        service.runOnce();   // 完全空载
        for (int i = 0; i < 10; i++) {   // 低于最小样本量 100
            performance.recordQuery();
        }
        for (int i = 0; i < 5; i++) {    // 失败率 50% 但样本量不足
            performance.recordFailure(
                    com.example.dns.metrics.performance.FailureKind.NXDOMAIN);
        }
        service.runOnce();
        assertEquals(0, alerts().size(),
                "空载与低样本都必须静默（防启动期/夜间误风暴）");
    }

    // ===================== ⑦ 限速洪泛（P1-15 第 4 检测器） =====================

    @Test
    @Timeout(value = 60, unit = java.util.concurrent.TimeUnit.SECONDS)
    @DisplayName("限速洪泛：首轮建档不报；低样本/低比值不误报；三阈值达标触发")
    void rateLimitFloodDeltaAlerts() throws Exception {
        wirePersistence();
        wireService(persistence.auditLog());
        // 首轮：绝对值已达阈值也只建档（重启不误报）
        bumpRateLimit(150, 300);
        service.runOnce();
        assertEquals(0, alerts().size(), "首轮只建档不得触发");
        // 负例①：差分低于最小拒绝量 100（total 亦低于 200）
        bumpRateLimit(50, 100);
        service.runOnce();
        assertEquals(0, alerts().size(), "低样本差分不得触发");
        // 负例②：比值不足（100/10000 = 1% < 25%，正常高流量稀释）
        bumpRateLimit(100, 10_000);
        service.runOnce();
        assertEquals(0, alerts().size(), "比值低于阈值不得触发");
        // 正例：差分 150/300 → 比值 50%，双样本量达标
        bumpRateLimit(150, 300);
        service.runOnce();
        List<AuditLogRecord> fired = alerts();
        assertEquals(1, fired.size(), "三阈值同时达标必须触发: " + describe(fired));
        AuditLogRecord alert = fired.get(0);
        assertEquals("global", alert.target(), "限速拒绝为全局判定");
        assertTrue(alert.details().contains("Type: rate-limit-flood"), alert.details());
        assertTrue(alert.details().contains("DeltaRateLimited: 150"), alert.details());
        assertTrue(alert.details().contains("DeltaTotal: 300"), alert.details());
        assertEquals(1, alertCounter("rate-limit-flood"));
    }

    private void bumpRateLimit(long rateLimited, long total) {
        for (int i = 0; i < rateLimited; i++) {
            registry.incrementCounter("dns.query.rate_limited");
        }
        for (int i = 0; i < total; i++) {
            registry.incrementCounter("dns.query.total");
        }
    }
}