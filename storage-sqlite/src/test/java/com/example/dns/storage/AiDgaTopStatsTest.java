/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AI 疑似威胁 Top5「时间积分物化表」测试：eTLD+1 提取、SUM 分钟桶聚合、令牌桶整形、
 * 历史回填幂等、保留期清理、海量查询性能红线。
 */
class AiDgaTopStatsTest {

    private static final long MINUTE_MS = 60_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
        }
    }

    private SqlitePersistenceService newService() throws IOException, SQLException {
        return SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                // 关闭异步回填，保证用例对桶数据有完全控制（回填由专项用例显式验证）
                .sldMinuteBackfillOnStartup(false)
                .open();
    }

    private SqlitePersistenceService newService(long tokenCapacity, double tokenRate)
            throws IOException, SQLException {
        return SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .cleanupOnStartup(false)
                .sldMinuteBackfillOnStartup(false)
                .sldMinuteTokenCapacity(tokenCapacity)
                .sldMinuteTokenRatePerSecond(tokenRate)
                .open();
    }

    /** 走真实写路径（明细 + 同事务物化分钟桶），避免异步刷盘竞态。 */
    private void insert(long ts, String ip, String domain) throws SQLException {
        service.storage().executeWrite(connection ->
                new AiDgaLogDao(service.sldMinute()).batchInsert(connection,
                        List.of(new AiDgaLogRecord(ts, ip, domain, 0.9))));
    }

    /** 仅写明细、不物化（用于验证回填/性能与明细解耦）。 */
    private void insertDetailOnly(List<AiDgaLogRecord> records) throws SQLException {
        service.storage().executeWrite(connection ->
                new AiDgaLogDao().batchInsert(connection, records));
    }

    @Test
    @DisplayName("二级域名 eTLD+1 规则：a.b.com.cn→b.com.cn、co.uk、单段/两段边界")
    void domainSldRules() {
        assertEquals("b.com.cn", DomainSld.sld("a.b.com.cn"));
        assertEquals("b.com.cn", DomainSld.sld("A.B.COM.CN."));
        assertEquals("bbc.co.uk", DomainSld.sld("www.bbc.co.uk"));
        assertEquals("zzcdnx.com", DomainSld.sld("vqenkmvqnkpcbnbjnnji.dy.zzcdnx.com"));
        assertEquals("foo.gov.cn", DomainSld.sld("foo.gov.cn"));
        assertEquals("example.com", DomainSld.sld("a.example.com"));
        assertEquals("localhost", DomainSld.sld("localhost"));
        assertEquals("", DomainSld.sld(null));
    }

    @Test
    @DisplayName("域名聚合：a.b.com.cn 归并为 b.com.cn，绝不简单取最后两段（com.cn）")
    void aggregatesPublicSuffixCorrectly() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        insert(now, "10.0.0.1", "a.b.com.cn");
        insert(now, "10.0.0.1", "sub.a.b.com.cn"); // 同为 b.com.cn
        insert(now, "10.0.0.2", "x.y.com.cn");      // → y.com.cn
        insert(now, "10.0.0.3", "vqenkmvqnkpcbnbjnnji.dy.zzcdnx.com");

        List<TopStatItem> top = service.sldMinute().topDomains(now - 1_000, now + 1_000, 5);
        Map<String, Long> counts = new LinkedHashMap<>();
        for (TopStatItem item : top) {
            counts.put(item.name(), item.value());
        }
        assertEquals(2L, counts.get("b.com.cn"), "a.b.com.cn 与 sub.a.b.com.cn 应归并为 b.com.cn");
        assertEquals(1L, counts.get("y.com.cn"));
        assertEquals(1L, counts.get("zzcdnx.com"));
        assertFalse(counts.containsKey("com.cn"), "红线：绝不能简单取最后两段得到 com.cn");
    }

    @Test
    @DisplayName("客户端 IP 聚合：按区间 SUM(分钟桶) 降序 Top N")
    void aggregatesTopIpsDescending() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        insert(now, "192.168.0.1", "a.zzcdnx.com");
        insert(now, "192.168.0.1", "b.zzcdnx.com");
        insert(now, "192.168.0.1", "c.zzcdnx.com");
        insert(now, "192.168.0.2", "d.zzcdnx.com");

        List<TopStatItem> top = service.sldMinute().topClientIps(now - 1_000, now + 1_000, 5);
        assertEquals(2, top.size());
        assertEquals("192.168.0.1", top.get(0).name());
        assertEquals(3L, top.get(0).value());
        assertEquals("192.168.0.2", top.get(1).name());
        assertEquals(1L, top.get(1).value());
    }

    @Test
    @DisplayName("令牌桶整形：容量耗尽后物化被丢弃，但 ai_dga_logs 明细全部落盘")
    void tokenBucketLimitsMaterializationButKeepsDetail() throws Exception {
        service = newService(10L, 0.0d); // 容量 10、不补充：200 次尝试仅 10 次成功
        long now = System.currentTimeMillis();
        for (int i = 0; i < 100; i++) {
            insert(now, "10.0.1." + i, "l" + i + ".zzcdnx.com");
        }
        assertEquals(100L, service.aiDgaLog().countAll(), "明细必须全部落盘");
        assertTrue(service.sldMinute().count() <= 10L,
                "物化桶数不得超过令牌数，实际=" + service.sldMinute().count());
        assertEquals(190L, service.sldMinute().droppedCount(),
                "100 条明细 × (domain+ip)=200 次尝试，容量 10 → 丢弃 190 次");
    }

    @Test
    @DisplayName("令牌桶时间积分：随时间线性补充令牌")
    void tokenBucketRefillsOverTime() {
        long[] clock = {0L};
        // 容量 2、速率 10 个/秒（=0.01 个/毫秒）
        TokenBucket bucket = new TokenBucket(2L, 10.0d, () -> clock[0]);
        assertTrue(bucket.tryAcquire());
        assertTrue(bucket.tryAcquire());
        assertFalse(bucket.tryAcquire(), "初始容量 2 用尽后应拒绝");
        clock[0] = 200_000_000L; // 前进 200ms → 补充 2 个令牌
        assertTrue(bucket.tryAcquire());
        assertTrue(bucket.tryAcquire());
        assertFalse(bucket.tryAcquire());
        assertEquals(2L, bucket.rejectedCount());
    }

    @Test
    @DisplayName("历史回填幂等：重复回填不翻倍，SUM 等于明细计数")
    void backfillIsIdempotent() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        insertDetailOnly(List.of(
                new AiDgaLogRecord(now, "10.2.0.1", "a.b.com.cn", 0.9),
                new AiDgaLogRecord(now, "10.2.0.1", "sub.a.b.com.cn", 0.9)));

        service.backfillSldMinuteNow();
        long first = valueOf(service.sldMinute().topDomains(now - 1_000, now + 1_000, 5), "b.com.cn");
        service.backfillSldMinuteNow();
        long second = valueOf(service.sldMinute().topDomains(now - 1_000, now + 1_000, 5), "b.com.cn");

        assertEquals(2L, first);
        assertEquals(2L, second, "重复回填必须幂等，不得累加成 4");
    }

    @Test
    @DisplayName("清理机制：cleanupOnce 删除早于保留期（7d）的分钟桶")
    void cleanupRemovesExpiredBuckets() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        long oldMinute = SldMinuteAggregator.minuteFloor(now - 8L * 24 * 3_600_000L);
        long newMinute = SldMinuteAggregator.minuteFloor(now);
        service.storage().executeWrite(connection -> {
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO sld_minute (sld_type, sld, minute_ts, cnt) VALUES (?,?,?,?)")) {
                ps.setString(1, "domain");
                ps.setString(2, "old.example.com");
                ps.setLong(3, oldMinute);
                ps.setInt(4, 5);
                ps.executeUpdate();
                ps.setString(2, "new.example.com");
                ps.setLong(3, newMinute);
                ps.setInt(4, 1);
                ps.executeUpdate();
            }
            return null;
        });

        Map<String, Object> report = service.cleanupOnce();
        assertEquals(1, ((Number) report.get("sldMinuteDeleted")).intValue());
        assertEquals(1L, service.sldMinute().count(), "新桶保留、旧桶删除");
    }

    @Test
    @DisplayName("性能红线：8 万行明细回填后，Top5 SUM 查询 < 100ms 且与明细规模解耦")
    void largeVolumeQueryUnder100ms() throws Exception {
        service = newService();
        long now = System.currentTimeMillis();
        String[] bases = {"zzcdnx.com", "qwe.net", "bad.cn", "evil.org",
                "track.co.uk", "foo.gov.cn", "bar.edu", "qux.com"};
        Random random = new Random(7L);
        List<AiDgaLogRecord> batch = new ArrayList<>(80_000);
        for (int i = 0; i < 80_000; i++) {
            String label = randomLabel(random, 12);
            String domain = label + "." + bases[i % bases.length];
            // 少量不同 IP，模拟真实客户端集合，保证 ip 桶也被压缩
            String ip = "10.0.0." + (i % 50);
            long ts = now - (i % 60) * MINUTE_MS; // 分布在最近 1 小时
            batch.add(new AiDgaLogRecord(ts, ip, domain, 0.9));
        }
        insertDetailOnly(batch);
        service.backfillSldMinuteNow();

        long bucketRows = service.sldMinute().count();
        assertTrue(bucketRows < 10_000L, "分钟桶应远小于 8 万明细，实际=" + bucketRows);

        // 预热
        service.sldMinute().topDomains(now - 3_600_000L, now, 5);
        long start = System.nanoTime();
        List<TopStatItem> top = service.sldMinute().topDomains(now - 3_600_000L, now, 5);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        System.out.println("[perf] Top5 SUM over " + bucketRows + " buckets (80000 detail) = "
                + elapsedMs + " ms");

        assertEquals(5, top.size());
        assertTrue(elapsedMs < 100L, "Top5 物化查询超 100ms 红线: " + elapsedMs + "ms");
    }

    private static long valueOf(List<TopStatItem> items, String name) {
        for (TopStatItem item : items) {
            if (item.name().equals(name)) {
                return item.value();
            }
        }
        return 0L;
    }

    private static String randomLabel(Random random, int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append((char) ('a' + random.nextInt(26)));
        }
        return sb.toString();
    }
}