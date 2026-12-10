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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 分钟桶物化聚合器：把 AI 疑似威胁明细的写入，整形为「对象 × 分钟」的计数增量。
 *
 * <p><b>时间积分</b>：Top5 不再扫明细，而是对分钟桶做 {@code SUM(cnt)}（先积分再区间差分），
 * 查询代价只与「桶数量」相关，与明细行数解耦。</p>
 *
 * <p><b>令牌桶整形</b>：每次物化更新前 {@link TokenBucket#tryAcquire()}，取不到令牌即丢弃
 * 该次桶更新并打印限流 WARN（每 {@value #WARN_INTERVAL_MS} 毫秒最多一条），从而在突发
 * 恶意流量下保护 SQLite 写锁；<b>明细日志 {@code ai_dga_logs} 的落盘不受影响</b>。</p>
 *
 * <p><b>事务一致性</b>：{@link #accumulateBatch(Connection, List)} 接收调用方（异步刷盘）
 * 已开启的事务连接，与明细插入处于同一 {@code executeWrite} 事务内。</p>
 */
public final class SldMinuteAggregator {

    /** 统计类型：二级域名。 */
    public static final String TYPE_DOMAIN = "domain";
    /** 统计类型：客户端 IP。 */
    public static final String TYPE_IP = "ip";

    private static final long MINUTE_MS = 60_000L;
    private static final long WARN_INTERVAL_MS = 10_000L;

    private final SqliteStorage storage;
    private final SldMinuteDao dao;
    private final TokenBucket tokens;
    private final AtomicLong dropped = new AtomicLong();
    private volatile long lastWarnMs;

    SldMinuteAggregator(SqliteStorage storage, SldMinuteDao dao, TokenBucket tokens) {
        this.storage = storage;
        this.dao = dao;
        this.tokens = tokens;
    }

    /**
     * 在明细写事务内批量物化分钟桶（每条记录最多更新 domain、ip 两个桶）。
     *
     * @param connection 已开启的事务连接（与明细插入同一事务）
     * @param records    本批明细记录
     * @throws SQLException 物化失败（事务回滚，与明细保持强一致）
     */
    void accumulateBatch(Connection connection, List<AiDgaLogRecord> records) throws SQLException {
        if (records == null || records.isEmpty()) {
            return;
        }
        try (PreparedStatement ps = connection.prepareStatement(SldMinuteDao.UPSERT_SQL)) {
            int pending = 0;
            for (AiDgaLogRecord record : records) {
                if (record == null) {
                    continue;
                }
                pending += bindIfAcquired(ps, TYPE_DOMAIN, DomainSld.sld(record.domain()),
                        record.timestampEpochMs());
                pending += bindIfAcquired(ps, TYPE_IP, record.clientIp(), record.timestampEpochMs());
            }
            if (pending > 0) {
                ps.executeBatch();
            }
        }
    }

    /** 取到令牌才加入批更新；返回 1 表示已入批。 */
    private int bindIfAcquired(PreparedStatement ps, String sldType, String sld, long timestampMs)
            throws SQLException {
        if (sld == null || sld.isEmpty()) {
            return 0;
        }
        if (!tokens.tryAcquire()) {
            onDropped();
            return 0;
        }
        ps.setString(1, sldType);
        ps.setString(2, sld);
        ps.setLong(3, minuteFloor(timestampMs));
        ps.addBatch();
        return 1;
    }

    /** 丢弃计数 + 限流 WARN（每 10s 最多一条，避免刷屏）。 */
    private void onDropped() {
        long total = dropped.incrementAndGet();
        long now = System.currentTimeMillis();
        if (now - lastWarnMs >= WARN_INTERVAL_MS) {
            lastWarnMs = now;
            System.err.println("[WARN] sld_minute 物化更新被令牌桶限流丢弃，累计 " + total
                    + " 次（ai_dga_logs 明细落盘不受影响）");
        }
    }

    /**
     * 被令牌桶限流丢弃的物化更新次数（诊断/测试）。
     *
     * @return 累计丢弃次数
     */
    public long droppedCount() {
        return dropped.get();
    }

    /** 当前可用令牌数（诊断/测试）。 */
    public long availableTokens() {
        return (long) tokens.availableTokens();
    }

    /**
     * 二级域名区间 Top N（SUM 分钟桶）。
     *
     * @param fromEpochMs 起始时间（含，毫秒）
     * @param toEpochMs   结束时间（含，毫秒）
     * @param limit       Top N
     * @return 按区间累计次数降序的二级域名排行
     * @throws SQLException 查询失败
     */
    public List<TopStatItem> topDomains(long fromEpochMs, long toEpochMs, int limit)
            throws SQLException {
        return storage.executeRead(connection -> dao.top(connection, TYPE_DOMAIN,
                minuteFloor(fromEpochMs), minuteFloor(toEpochMs), limit));
    }

    /**
     * 客户端 IP 区间 Top N（SUM 分钟桶）。
     *
     * @param fromEpochMs 起始时间（含，毫秒）
     * @param toEpochMs   结束时间（含，毫秒）
     * @param limit       Top N
     * @return 按区间累计次数降序的客户端 IP 排行
     * @throws SQLException 查询失败
     */
    public List<TopStatItem> topClientIps(long fromEpochMs, long toEpochMs, int limit)
            throws SQLException {
        return storage.executeRead(connection -> dao.top(connection, TYPE_IP,
                minuteFloor(fromEpochMs), minuteFloor(toEpochMs), limit));
    }

    /**
     * 后台历史回填：把 {@code ai_dga_logs} 历史明细聚合一次写入 {@code sld_minute}。
     * 覆盖式 UPSERT，幂等（重复执行不翻倍）。
     *
     * @throws SQLException 回填失败
     */
    public void backfill() throws SQLException {
        storage.executeWrite(dao::backfill);
    }

    /**
     * 清理早于阈值的分钟桶（保留窗口由清理任务统一传 7d 口径）。
     *
     * @param cutoffEpochMs 保留下界（毫秒，早于该时刻的分钟桶删除）
     * @return 删除行数
     * @throws SQLException 删除失败
     */
    int deleteBefore(long cutoffEpochMs) throws SQLException {
        return storage.executeWrite(connection ->
                dao.deleteBefore(connection, minuteFloor(cutoffEpochMs)));
    }

    /** 清空分钟桶表（管理端清除保存数据联动）。 */
    void clear() throws SQLException {
        storage.executeWrite(dao::clear);
    }

    /** 分钟桶行数（诊断/测试）。 */
    public long count() throws SQLException {
        return storage.executeRead(dao::count);
    }

    /** 毫秒 → 分钟对齐（向下取整）。 */
    static long minuteFloor(long epochMs) {
        return (epochMs / MINUTE_MS) * MINUTE_MS;
    }
}