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

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 有界日志队列 + 单虚拟线程批量刷盘（错误/运行/慢日志共用）。
 *
 * <p><b>热路径零阻塞：</b>{@link #offer(Object)} 只调用 {@link BlockingQueue#offer}
 * （非阻塞），队列满时直接返回 false 并累加丢弃计数，<b>绝不</b>把 DNS 主线程
 * 背压在 SQLite 上。每累计 {@value #DROP_WARN_INTERVAL} 条丢弃打印一次 WARN，
 * 避免逐条 stderr 打满磁盘（历史踩坑）。</p>
 *
 * <p><b>写盘串行：</b>单后台线程一次性 drainTo 最多 128 条，经
 * {@link SqliteStorage#executeWrite} 在一个事务内批量插入；该入口复用
 * {@code ReentrantLock}，与查询日志/操作日志/统计刷盘互斥，规避 {@code SQLITE_BUSY}。</p>
 *
 * <p><b>关闭：</b>{@link #close()} 置停止标志、中断等待并兜底 drain，保证平缓重启
 * 不丢队列尾部条目（极端崩溃场景允许丢失，日志不允许反压业务）。</p>
 *
 * @param <T> 队列元素类型（只保存轻量记录，严禁持有 DNS 报文等大对象）
 */
final class AsyncLogFlusher<T> implements AutoCloseable {

    /** 默认队列容量：热路径最多占用约 8K 个轻量记录。 */
    static final int DEFAULT_QUEUE_CAPACITY = 8_192;
    /** 单批最大条数。 */
    private static final int BATCH_SIZE = 128;
    /** 丢弃告警间隔。 */
    static final long DROP_WARN_INTERVAL = 10_000L;

    /** 批量落盘函数（在事务连接上执行）。 */
    @FunctionalInterface
    interface BatchWriter<T> {
        int write(Connection connection, List<T> batch) throws SQLException;
    }

    /** 整表清空函数（在事务连接上执行，DAO {@code clear(Connection)} 的方法引用）。 */
    @FunctionalInterface
    interface TableCleaner {
        int clearTable(Connection connection) throws SQLException;
    }

    private final String description;
    private final SqliteStorage storage;
    private final BatchWriter<T> writer;
    private final BlockingQueue<T> queue;
    /**
     * 清表互斥锁（同 {@code AuditLogService.writeGuard} 语义）：flush 批次写入与
     * {@link #clearAll(TableCleaner)} 串行，管理端「清除保存数据」与后台落盘
     * 竞态时不出现"清表之后旧批次又写回"的残留。
     */
    private final Object writeGuard = new Object();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicLong dropped = new AtomicLong();
    private final Thread worker;

    /**
     * 创建并启动后台刷盘线程。
     *
     * @param threadName  虚拟线程名（便于 jstack 定位）
     * @param description 日志描述（丢弃告警文案）
     * @param storage     SQLite 存储（写锁与事务由它提供）
     * @param capacity    队列容量，内部下限 64
     * @param writer      批量写入器
     */
    AsyncLogFlusher(String threadName, String description, SqliteStorage storage,
                    int capacity, BatchWriter<T> writer) {
        this(threadName, description, storage, capacity, writer, true);
    }

    /**
     * 测试用构造：{@code startWorker=false} 时只入队、不启动消费者，
     * 便于验证「队列满时 offer 立即返回 false 且不阻塞」。
     */
    AsyncLogFlusher(String threadName, String description, SqliteStorage storage,
                    int capacity, BatchWriter<T> writer, boolean startWorker) {
        this.description = description;
        this.storage = storage;
        this.writer = writer;
        this.queue = new LinkedBlockingQueue<>(Math.max(64, capacity));
        this.worker = startWorker
                ? Thread.ofVirtual().name(threadName).start(this::drainLoop)
                : null;
    }

    /**
     * 非阻塞入队。
     *
     * @param entry 日志记录
     * @return true 入队成功；false 已停止或队列满（计入丢弃计数）
     */
    boolean offer(T entry) {
        if (entry == null || !running.get()) {
            return false;
        }
        if (queue.offer(entry)) {
            return true;
        }
        long total = dropped.incrementAndGet();
        if (total % DROP_WARN_INTERVAL == 0) {
            System.err.println("[WARN] " + description + " 队列已满，累计丢弃 "
                    + total + " 条（DNS 主线程未阻塞）");
        }
        return false;
    }

    /** 累计丢弃条数（诊断/测试）。 */
    long droppedCount() {
        return dropped.get();
    }

    /** 当前积压条数（诊断/测试）。 */
    int pendingCount() {
        return queue.size();
    }

    /** 当前队列容量（诊断/测试）。 */
    int capacity() {
        return queue.remainingCapacity() + queue.size();
    }

    private void drainLoop() {
        List<T> batch = new ArrayList<>(BATCH_SIZE);
        while (running.get() || !queue.isEmpty()) {
            try {
                T first = queue.poll(200, TimeUnit.MILLISECONDS);
                if (first == null) {
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, BATCH_SIZE - 1);
                writeBatch(batch);
                batch.clear();
            } catch (InterruptedException e) {
                if (!running.get()) {
                    break;
                }
                Thread.currentThread().interrupt();
                break;
            }
        }
        queue.drainTo(batch);
        writeBatch(batch);
    }

    private void writeBatch(List<T> batch) {
        if (batch.isEmpty()) {
            return;
        }
        // 与 clearAll 互斥：避免"清表之后在途批次又写回"造成清理不彻底
        synchronized (writeGuard) {
            try {
                storage.executeWrite(connection -> writer.write(connection, batch));
            } catch (SQLException | RuntimeException ignored) {
                // 落盘失败不重试、不回压业务线程；丢弃量可通过 dropped 计数观察
            }
        }
    }

    /**
     * 丢弃队列中未落盘条目 + 清空整表（管理端「清除保存数据」入口，与
     * {@code AuditLogService.clearAll()} 同一互斥模式）：{@code queue.clear()}
     * 与锁内 {@code DELETE} 串行于 flush 批次写入（{@code writeGuard}），
     * 消除常见竞态「清表之后队列旧条目又写回」；与 audit 通道一致，
     * 已 drain 出队、正等待锁的单个在途批次不在本互斥保证范围内。
     *
     * @param cleaner DAO 整表清空方法引用
     * @throws SQLException 删表失败（调用方转 500 提示）
     */
    void clearAll(TableCleaner cleaner) throws SQLException {
        queue.clear();
        synchronized (writeGuard) {
            storage.executeWrite(cleaner::clearTable);
        }
    }

    /**
     * 停止刷盘线程并排空剩余条目（幂等）。
     */
    @Override
    public void close() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (worker != null) {
            worker.interrupt();
            try {
                worker.join(3_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        List<T> remaining = new ArrayList<>();
        queue.drainTo(remaining);
        writeBatch(remaining);
    }
}