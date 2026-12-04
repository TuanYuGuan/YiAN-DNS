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

package com.example.dns.proxy.concurrent;

import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.IntSupplier;

/**
 * 基于微积分预测的虚拟线程并发闸门。
 *
 * <p>该组件把“当前活跃虚拟线程数 + 任务积压数”作为一维负载序列，每秒采样一次，
 * 交由 {@link PredictiveCapacityCalculator} 计算 EMA、一二三阶导数、5 秒泰勒预测、
 * 噪声降阶与拉格朗日安全边际，然后动态调整 {@link Semaphore} 的许可数。</p>
 *
 * <p><b>三条工程分层（不得合并）：</b></p>
 * <ol>
 *   <li><b>预测计算路径</b>：单一平台采样线程每个周期调用一次计算器，只通过
 *       {@code volatile} 发布 {@link CapacityForecast}，不做同步阻塞。</li>
 *   <li><b>容量调整路径</b>：低频调用 {@code release(int)} /
 *       {@code reducePermits(int)}，允许 Semaphore 内部锁开销。</li>
 *   <li><b>拒绝决策路径</b>：任务提交时先 {@code tryAcquire()}；失败立即抛
 *       {@link RejectedExecutionException}，绝不为被拒绝的任务创建虚拟线程。</li>
 * </ol>
 *
 * <p><b>Semaphore 约束：</b>JDK 的 {@link Semaphore#reducePermits(int)} 是
 * {@code protected} 方法，外部无法调用。因此本类内部定义私有子类
 * {@link DynamicPermitSemaphore}，通过 public 方法 {@code shrink(int)} 暴露缩容能力。
 * 扩容/缩容严格以 {@code availablePermits()} 为当前值计算差值：</p>
 * <pre>
 * current = semaphore.availablePermits();
 * if (target &gt; current)      semaphore.release(target - current);
 * else if (target &lt; current) semaphore.shrink(current - target);
 * </pre>
 *
 * <p><b>防抖死区（工程加固）：</b>泰勒预测是连续浮点量，稳态下可能因
 * {@code ceil}/{@code round} 的尾差造成许可数每秒 ±1 抖动。因此许可目标
 * 与上一次已应用目标之差不超过 {@code deadBand} 时不调用 Semaphore 变更方法。
 * 该机制不改变五条数学公式，只减少无意义的容量调整开销。</p>
 *
 * <p><b>关闭语义：</b>{@link #close()} 会取消后台采样任务并关闭
 * {@link ScheduledExecutorService}。已经进入执行队列的虚拟线程不会被强制中断，
 * 它们执行完成后仍会正常归还许可。</p>
 */
public final class PredictiveVirtualThreadGuard implements AutoCloseable {

    private static final System.Logger LOGGER =
            System.getLogger(PredictiveVirtualThreadGuard.class.getName());

    /** 采样间隔：公式契约 Δt = 1s。 */
    public static final int SAMPLE_INTERVAL_SECONDS = 1;

    /** 关闭时等待采样线程终止的秒数。 */
    private static final long SHUTDOWN_TIMEOUT_SECONDS = 2L;

    private final DynamicPermitSemaphore semaphore;
    private final PredictiveCapacityCalculator calculator;
    private final ScheduledExecutorService sampler;
    private final ScheduledFuture<?> samplingTask;
    private final IntSupplier backlogSupplier;
    private final int deadBand;

    private final AtomicInteger activeVirtualThreads = new AtomicInteger();
    private final AtomicLong virtualThreadSequence = new AtomicLong();
    private final LongAdder admittedTasks = new LongAdder();
    private final LongAdder rejectedTasks = new LongAdder();
    private final AtomicBoolean closed = new AtomicBoolean();

    /**
     * 最新预测快照。volatile 发布，提交线程读取时无锁。
     */
    private volatile CapacityForecast latestForecast;

    /**
     * 上一次真正应用到 Semaphore 的许可目标，仅采样线程访问。
     * {@link Integer#MIN_VALUE} 表示尚未应用过任何目标。
     */
    private int lastAppliedTarget = Integer.MIN_VALUE;

    /**
     * 使用默认参数构建闸门：初始许可等于最大虚拟线程数，最小许可为 1，
     * 防抖死区为 1，任务积压数视为 0。
     *
     * @param maxVirtualThreads  最大虚拟线程数（公式中的 MAX_VIRTUAL_THREADS）
     * @param minSafetyThreshold 最小安全阈值（公式中的 MIN_SAFETY_THRESHOLD）
     * @param maxJerkLimit       三阶导变化率防御上限（公式中的 MAX_JERK_LIMIT）
     */
    public PredictiveVirtualThreadGuard(int maxVirtualThreads,
                                        int minSafetyThreshold,
                                        double maxJerkLimit) {
        this(maxVirtualThreads, minSafetyThreshold, maxJerkLimit,
                maxVirtualThreads, 1, 1, () -> 0);
    }

    /**
     * 构建闸门。
     *
     * @param maxVirtualThreads  最大虚拟线程数，必须大于 0
     * @param minSafetyThreshold 最小安全阈值，必须在 {@code [minPermits, maxVirtualThreads]} 内
     * @param maxJerkLimit       三阶导变化率防御上限，必须为正的有限数
     * @param initialPermits     初始许可数，必须在 {@code [minPermits, maxVirtualThreads]} 内
     * @param minPermits         动态缩容时允许的最小许可数，必须大于 0
     * @param deadBand           许可目标防抖死区，必须大于等于 0
     * @param backlogSupplier    任务积压数提供者，每采样周期调用一次，返回值不得为负
     */
    public PredictiveVirtualThreadGuard(int maxVirtualThreads,
                                        int minSafetyThreshold,
                                        double maxJerkLimit,
                                        int initialPermits,
                                        int minPermits,
                                        int deadBand,
                                        IntSupplier backlogSupplier) {
        if (initialPermits < 1 || initialPermits > maxVirtualThreads) {
            throw new IllegalArgumentException("initialPermits 必须在 [1, maxVirtualThreads] 内");
        }
        if (deadBand < 0) {
            throw new IllegalArgumentException("deadBand 不能为负数");
        }
        this.calculator = new PredictiveCapacityCalculator(
                maxVirtualThreads, minSafetyThreshold, maxJerkLimit, minPermits);
        this.semaphore = new DynamicPermitSemaphore(initialPermits);
        this.backlogSupplier = Objects.requireNonNull(backlogSupplier, "backlogSupplier");
        this.deadBand = deadBand;
        this.latestForecast = calculator.latest();
        this.sampler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            final Thread thread = new Thread(runnable, "predictive-capacity-sampler");
            thread.setDaemon(true);
            return thread;
        });
        // 首次延迟 1 秒，避免冷启动瞬间用“零负载”把许可直接压到最小值。
        this.samplingTask = sampler.scheduleAtFixedRate(
                this::sampleSafely,
                SAMPLE_INTERVAL_SECONDS,
                SAMPLE_INTERVAL_SECONDS,
                TimeUnit.SECONDS);
    }

    /**
     * 提交一个任务。
     *
     * <p>只有 {@code tryAcquire()} 成功之后才会创建虚拟线程。许可不足时立即抛出
     * {@link RejectedExecutionException}，不会产生任何虚拟线程。</p>
     *
     * @param task 待执行任务
     * @throws RejectedExecutionException 闸门已关闭或许可不足时抛出
     */
    public void executeTask(Runnable task) {
        Objects.requireNonNull(task, "task");

        if (closed.get()) {
            throw new RejectedExecutionException("预测性并发闸门已关闭");
        }

        // 拒绝决策路径：先拿许可，失败立即拒绝，绝不先创建虚拟线程。
        if (!semaphore.tryAcquire()) {
            rejectedTasks.increment();
            final CapacityForecast forecast = latestForecast;
            throw new RejectedExecutionException(
                    "预测性并发闸门已满：availablePermits=" + semaphore.availablePermits()
                            + ", targetPermits=" + forecast.targetPermits()
                            + ", safetyPermitLimit=" + forecast.safetyPermitLimit());
        }

        // 与 close() 的极窄竞态兜底：关闭信号在拿许可之后到达时归还许可并拒绝。
        if (closed.get()) {
            semaphore.release();
            rejectedTasks.increment();
            throw new RejectedExecutionException("预测性并发闸门正在关闭");
        }

        admittedTasks.increment();
        activeVirtualThreads.incrementAndGet();
        try {
            Thread.ofVirtual()
                    .name("predictive-vthread-", virtualThreadSequence.incrementAndGet())
                    .start(() -> runTaskAndRelease(task));
        } catch (Throwable startFailure) {
            // 虚拟线程启动失败（如内存不足）时必须回滚已租借的许可，否则许可永久泄漏。
            activeVirtualThreads.decrementAndGet();
            admittedTasks.decrement();
            semaphore.release();
            rejectedTasks.increment();
            throw new RejectedExecutionException("虚拟线程启动失败", startFailure);
        }
    }

    /**
     * 后台采样入口。任何计算异常都被隔离，绝不让
     * {@code scheduleAtFixedRate} 因一次异常永久停止。
     */
    private void sampleSafely() {
        if (closed.get()) {
            return;
        }
        try {
            final int backlog = Math.max(0, backlogSupplier.getAsInt());
            final int load = activeVirtualThreads.get() + backlog;
            final CapacityForecast forecast = calculator.update(load, System.currentTimeMillis());
            latestForecast = forecast;
            rebalancePermits(forecast);
        } catch (Throwable failure) {
            LOGGER.log(System.Logger.Level.ERROR,
                    "预测采样失败，保持当前许可数不变", failure);
        }
    }

    /**
     * 按预测目标调整 Semaphore 许可。
     *
     * <p>严格遵循规格：先读取 {@code availablePermits()}，目标更大时调用
     * {@code release(delta)}，目标更小时通过私有子类调用
     * {@code reducePermits(delta)}。{@code targetPermits} 是“期望的剩余可用许可数”。</p>
     */
    private void rebalancePermits(CapacityForecast forecast) {
        final int target = forecast.targetPermits();

        // 工程加固：防抖死区，吸收浮点尾差造成的 ±1 反复调整。
        if (lastAppliedTarget != Integer.MIN_VALUE
                && Math.abs(target - lastAppliedTarget) <= deadBand) {
            return;
        }

        final int current = semaphore.availablePermits();
        if (target > current) {
            // 扩容：release 归还的是“新增许可”，不是突破上限。
            semaphore.release(target - current);
        } else if (target < current) {
            // 缩容：必须通过子类暴露的 reducePermits 收回许可。
            semaphore.shrink(current - target);
        }
        lastAppliedTarget = target;

        LOGGER.log(System.Logger.Level.DEBUG,
                "许可调整完成: current={0}, target={1}, forecast={2}, noise={3}",
                current, target, forecast.predictedLoad(), forecast.noiseDominated());
    }

    private void runTaskAndRelease(Runnable task) {
        try {
            task.run();
        } catch (Throwable failure) {
            LOGGER.log(System.Logger.Level.ERROR,
                    "预测性闸门中的任务执行失败", failure);
        } finally {
            // 无论任务正常结束还是抛异常，都必须归还许可并减少活跃计数。
            // 顺序红线：先 release 归还许可，再 decrement 活跃计数——
            // 保证外部观测到 activeVirtualThreads==0 时，所有许可必已回到
            // Semaphore。若反过来（先减计数后归还），轮询活跃数归零的调用方
            // （管理端 await 完成、单测 awaitActiveZero 后断言 availablePermits）
            // 存在 active 已 0 而 permit 未还的瞬时窗口，读到少一个许可。
            semaphore.release();
            activeVirtualThreads.decrementAndGet();
        }
    }

    /**
     * 返回最新预测快照。
     *
     * @return 最新快照，构造完成后永不为 null
     */
    public CapacityForecast forecast() {
        return latestForecast;
    }

    /**
     * 当前可用的剩余许可数。
     *
     * @return {@link Semaphore#availablePermits()}
     */
    public int availablePermits() {
        return semaphore.availablePermits();
    }

    /**
     * 当前由本闸门跟踪的活跃虚拟线程数。
     *
     * @return 已启动且尚未结束的虚拟线程数
     */
    public int activeVirtualThreads() {
        return activeVirtualThreads.get();
    }

    /**
     * @return 已准入任务总数
     */
    public long admittedTasks() {
        return admittedTasks.sum();
    }

    /**
     * @return 已拒绝任务总数
     */
    public long rejectedTasks() {
        return rejectedTasks.sum();
    }

    /**
     * @return 闸门是否已经关闭
     */
    public boolean isClosed() {
        return closed.get();
    }

    /**
     * 关闭后台采样器。幂等；不中断已经启动的虚拟线程。
     */
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        samplingTask.cancel(true);
        sampler.shutdownNow();
        try {
            if (!sampler.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                LOGGER.log(System.Logger.Level.WARNING,
                        "预测采样器未在 {0} 秒内终止", SHUTDOWN_TIMEOUT_SECONDS);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            LOGGER.log(System.Logger.Level.WARNING,
                    "等待预测采样器终止时被中断", interrupted);
        }
    }

    /**
     * JDK 的 {@code Semaphore.reducePermits(int)} 为 protected，
     * 通过该私有子类以 public 方法暴露缩容能力，禁止外部凭空扩容。
     */
    private static final class DynamicPermitSemaphore extends Semaphore {

        private static final long serialVersionUID = 1L;

        private DynamicPermitSemaphore(int permits) {
            // 非公平模式：准入路径本身就是 tryAcquire 快速失败，公平排队没有收益。
            super(permits, false);
        }

        /**
         * 收回指定数量的许可。只有缩容路径可以调用。
         *
         * @param reduction 要收回的许可数，必须大于 0
         */
        public void shrink(int reduction) {
            if (reduction > 0) {
                reducePermits(reduction);
            }
        }
    }
}