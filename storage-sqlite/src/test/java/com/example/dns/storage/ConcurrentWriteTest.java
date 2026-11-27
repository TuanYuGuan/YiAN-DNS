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

import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 并发写入不死锁验证：审计入队线程、统计刷盘线程、清理任务、读线程同时打满
 * {@link SqliteStorage} 的 ReentrantLock 路径，所有线程必须在限定时间内完成
 * 且数据零丢失（写锁 + WAL + busy_timeout 的组合不会自锁/互锁）。
 */
class ConcurrentWriteTest {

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
    @DisplayName("8 写线程 × 250 条审计 + 并刷统计 + 并发清理/读：不死锁且计数精确")
    void concurrentWritersSerializeOnLock() throws Exception {
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                .statsCollector(() -> Map.of("counter:concurrent", 1.0d))
                .open();

        int writers = 8;
        int perWriter = 250;
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(writers + 3);
        AtomicInteger recorded = new AtomicInteger();
        AtomicReference<Throwable> failure = new AtomicReference<>();

        for (int w = 0; w < writers; w++) {
            final int id = w;
            Thread.ofVirtual().name("audit-writer-" + w).start(() -> {
                try {
                    start.await();
                    for (int i = 0; i < perWriter; i++) {
                        if (service.auditLog().record("u" + id, "BULK", "stress", "i=" + i)) {
                            recorded.incrementAndGet();
                        }
                        Thread.sleep(1);
                    }
                } catch (Throwable t) {
                    failure.compareAndSet(null, t);
                } finally {
                    done.countDown();
                }
            });
        }
        // 同窗口叠加：统计快照刷盘、整库清理、审计读取，全部与写线程争抢同一把锁
        Thread.ofVirtual().name("stats-flush").start(() -> {
            try {
                start.await();
                for (int i = 0; i < 50; i++) {
                    service.flushStatisticsNow();
                }
            } catch (Throwable t) {
                failure.compareAndSet(null, t);
            } finally {
                done.countDown();
            }
        });
        Thread.ofVirtual().name("cleaner").start(() -> {
            try {
                start.await();
                for (int i = 0; i < 5; i++) {
                    service.cleanupOnce();
                }
            } catch (Throwable t) {
                failure.compareAndSet(null, t);
            } finally {
                done.countDown();
            }
        });
        Thread.ofVirtual().name("reader").start(() -> {
            try {
                start.await();
                for (int i = 0; i < 50; i++) {
                    assertTrue(service.auditLog().recent(20) != null);
                }
            } catch (Throwable t) {
                failure.compareAndSet(null, t);
            } finally {
                done.countDown();
            }
        });

        start.countDown();
        // 死锁的直接表现是超时不退出；30 秒上限对 <10k 行 SQLite 绰绰有余
        assertTrue(done.await(30, TimeUnit.SECONDS), "并发任务未在时限内完成（疑似死锁）");
        // 队列容量 8192 > 8×250，不应有丢弃；若有丢弃说明背压逻辑异常
        assertEquals(0, service.auditLog().droppedCount(), "审计队列不应丢弃条目");
        assertNull(failure.get(), "并发过程中不应抛异常: " + failure.get());

        service.close();
        service = null;
        try (SqliteStorage reopened = SqliteStorage.open(tempDir.resolve("yiandns.db"))) {
            long stored = reopened.executeRead(conn -> new AuditLogDao().count(conn));
            assertEquals(writers * perWriter, stored, "close 排空后落盘行数必须与入队数一致");
        }
    }
}