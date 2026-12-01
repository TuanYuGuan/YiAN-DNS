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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 审计 VIP 队列满丢弃行为验证（等保合规修复回归）：
 * <ol>
 *   <li>极速灌入打满 2048 VIP 队列后 {@code record} 返回 false 且 {@code droppedCount} 递增；</li>
 *   <li>丢弃全程非阻塞（offer 语义，不拖慢生产者）；</li>
 *   <li><b>丢弃必须可感知</b>：stderr 出现 {@code [ERROR] 审计日志队列已满，发生丢弃！}，
 *       且按秒节流（合规修复：此前静默丢弃 58 万条、stderr 告警为 0）；</li>
 *   <li><b>指标联动</b>：{@code auditDropListener} 每次丢弃被回调、累计值与
 *       {@code droppedCount} 一致（dns-proxy 据此桥接 {@code dns.audit.dropped_total}）；</li>
 *   <li>丢弃后服务仍可继续接收审计事件（不进入错误状态）。</li>
 * </ol>
 * <p><b>语义变更（MiMO 红队 P0 修复后）：</b>生产装配已启用降级落盘
 * （队列满 → 写 {@code audit_fallback.log}，绝不丢弃，见 {@link AuditLogFallbackTest}）。
 * 本测试通过 {@code auditFallbackDisabled(true)} 显式禁用降级，还原「队列满即丢弃」
 * 旧语义——仅用于验证「降级文件也写失败（磁盘真故障）」时的最后兜底告警与指标联动链路。</p>
 */
class AuditLogQueueDropTest {

    @TempDir
    Path tempDir;

    private SqlitePersistenceService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.close();
            service = null;
        }
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("审计队列满：非阻塞丢弃计数、ERROR 告警按秒节流、指标回调联动、服务不进入错误态")
    void auditQueueDropsLoudlyWhenFull() throws Exception {
        AtomicLong listenerTotal = new AtomicLong();
        service = SqlitePersistenceService.builder()
                .dbFile(tempDir.resolve("yiandns.db"))
                // MiMO 修复后生产装配已启用降级落盘（队列满绝不丢）；本测试显式禁用
                // 降级，还原「队列满即丢弃」旧语义以验证最后兜底告警与指标联动链路
                .auditFallbackDisabled(true)
                .auditDropListener(total -> listenerTotal.set(total))
                .open();

        PrintStream originalErr = System.err;
        ByteArrayOutputStream errBuffer = new ByteArrayOutputStream();
        System.setErr(new PrintStream(errBuffer, true, StandardCharsets.UTF_8));

        final long droppedAfterBurst;
        final long falseReturns;
        final long elapsedMs;
        try {
            int threads = 4;
            int perThread = 150_000; // 4×150k 远超 2048 VIP 容量，逼出丢弃分支
            CountDownLatch start = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(threads);
            AtomicLong falseCount = new AtomicLong();

            for (int t = 0; t < threads; t++) {
                final int id = t;
                Thread.ofVirtual().name("audit-flood-" + id).start(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < perThread; i++) {
                            if (!service.auditLog().record("attacker", "198.51.100." + id,
                                    "LOGIN_FAILED", "auth", "burst-" + i)) {
                                falseCount.incrementAndGet();
                            }
                        }
                    } catch (Throwable ignored) {
                        // 生产者路径不允许抛异常；失败会计入 falseCount 差值
                    } finally {
                        done.countDown();
                    }
                });
            }

            long t0 = System.nanoTime();
            start.countDown();
            assertTrue(done.await(45, TimeUnit.SECONDS), "灌入线程未在时限内完成（疑似阻塞在队列上）");
            elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            falseReturns = falseCount.get();
            droppedAfterBurst = service.auditLog().droppedCount();

            // 1) 队列满丢弃真实发生
            assertTrue(droppedAfterBurst > 0,
                    "4×150k 极速灌入应打满 2048 VIP 容量产生丢弃，实际 dropped=" + droppedAfterBurst);
            // 2) 返回 false 次数与 dropped 计数一致（丢弃路径只 increment、不吞计数）
            assertEquals(droppedAfterBurst, falseReturns,
                    "record 返回 false 次数应与 droppedCount 一致");
            // 3) 非阻塞：60 万条灌入总耗时受生产者循环速度约束，远小于逐条落盘所需时间
            assertTrue(elapsedMs < 30_000, "灌入必须非阻塞完成，实际 " + elapsedMs + "ms");
        } finally {
            System.setErr(originalErr);
        }

        // 4) 丢弃必须可感知（等保合规修复证据）：stderr 出现 ERROR 告警
        String errOut = errBuffer.toString(StandardCharsets.UTF_8);
        assertTrue(errOut.contains("[ERROR] 审计日志队列已满，发生丢弃！"),
                "审计队列丢弃必须打印 ERROR 告警（此前静默丢弃 58 万条为合规缺陷），实际 stderr: "
                        + errOut);

        // 5) 告警按秒节流：ERROR 条数不得超过告警窗口数（防刷屏）
        long alarmLines = errOut.lines()
                .filter(line -> line.contains("审计日志队列已满"))
                .count();
        assertTrue(alarmLines >= 1, "至少打印一条丢弃告警");
        long maxAllowed = elapsedMs / AuditLogService.DROP_ALARM_INTERVAL_MS + 2;
        assertTrue(alarmLines <= maxAllowed,
                "丢弃告警必须按秒节流（防刷屏），实际 " + alarmLines + " 条 / " + elapsedMs
                        + "ms（上限 " + maxAllowed + "）");

        // 6) 指标回调联动：每次丢弃都触发 listener，累计值与 droppedCount 同源一致
        //    （dns-proxy 用该回调桥接 MetricsRegistry.incrementCounter("dns.audit.dropped_total")）
        assertEquals(droppedAfterBurst, listenerTotal.get(),
                "auditDropListener 收到的累计丢弃值必须与 droppedCount 一致（指标同源）");

        // 7) 丢弃后服务仍可接收新事件（不进入错误态）。注意：600k 灌入结束瞬间
        //    2048 VIP 队列仍可能满（SQLite 批量落库吞吐有限），record 的恢复
        //    需要 drainLoop 腾出空位——轮询等待排空，验证 offer 非阻塞语义恢复
        long recoverDeadline = System.currentTimeMillis() + 30_000L;
        boolean recovered = false;
        while (System.currentTimeMillis() < recoverDeadline) {
            if (service.auditLog().record("admin", "127.0.0.1", "LOGIN_SUCCESS", "auth",
                    "after-drop")) {
                recovered = true;
                break;
            }
            Thread.sleep(100);
        }
        assertTrue(recovered,
                "丢弃发生后 record 应在队列排空后恢复可用（30 秒内），实际 dropped="
                        + droppedAfterBurst);

        System.out.println("[合规修复-UT] 灌入 600000 条，dropped=" + droppedAfterBurst
                + "，ERROR告警=" + alarmLines + " 条（节流上限 " + maxAllowed
                + "），listener累计=" + listenerTotal.get() + "，耗时=" + elapsedMs + "ms");
    }
}