/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import com.example.dns.logging.QueryLogEntry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * P0-7 访问日志留存动态阈值：querylog-writer 的 purge 与状态快照均读取当前生效值，
 * 合规开关切换后下一次清理按新阈值执行，不即时回缩历史记录。
 */
class QueryLogRetentionSupplierTest {

    private static final long DAY_MS = 86_400_000L;

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
        }
    }

    @Test
    @DisplayName("访问日志动态供应器：180d → 7d 切换时 purge 只在切换后的清理执行")
    void queryRetentionSupplierFollowsSwitch() throws Exception {
        AtomicLong threshold = new AtomicLong(180 * DAY_MS);
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .queryLogRetentionMillis(7 * DAY_MS)
                .queryLogRetentionMillisSupplier(threshold::get)
                .auditLogRetentionMillis(90 * DAY_MS)
                .cleanupOnStartup(false)
                .open();
        long now = System.currentTimeMillis();
        service.storage().executeWrite(connection -> new QueryLogDao().batchInsert(connection,
                List.of(entry(now - 100 * DAY_MS), entry(now - 10 * DAY_MS), entry(now))));

        // 合规开启：180d 内记录全部保留
        service.queryLogStore().purge();
        assertEquals(3, service.queryLogCount());
        assertEquals(180 * DAY_MS,
                service.retentionMillisSnapshot().get("queryLogs").longValue());

        // 关闭合规：切换瞬间不立即删除；下一次 purge 按 7d 清理旧记录
        threshold.set(7 * DAY_MS);
        assertEquals(3, service.queryLogCount(), "开关切换不得即时回缩删除历史记录");
        service.queryLogStore().purge();
        assertEquals(1, service.queryLogCount());
        assertEquals(7 * DAY_MS,
                service.retentionMillisSnapshot().get("queryLogs").longValue());
    }

    private static QueryLogEntry entry(long timestampMs) {
        return new QueryLogEntry(timestampMs, "10.0.0.1", "a.example.com", "A",
                "NOERROR", false, true, "223.5.5.5:53", 12);
    }
}