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

package com.example.dns.proxy.predict;

import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;

/**
 * 归一化极值（labelMax）自适应校准引擎——彻底废除硬编码静态上界。
 *
 * <p><b>生命周期状态机（需求规范逐条落点）</b>：</p>
 * <ol>
 *   <li><b>冷启动期（{@value #COLD_START_HOURS}h 内）</b>：每次调用动态计算过去 72h
 *       封口小时流量的峰值 Peak，{@code labelMax = max(Peak×1.5, 10000)}
 *       （50% 余量 + 兜底防除零）；极值<b>不锁定</b>，窗口滑动整点刷新
 *       （新小时进窗、旧小时出窗，极值可升可降）；</li>
 *   <li><b>首次冻结（满 72h）</b>：置 {@code isCalibrated=true}、记录
 *       {@code lastCalibrationTime=now}、当前极值落盘；此后冷启动尖峰不再驱动标尺；</li>
 *   <li><b>滚动校正期（每 {@value #ROLLING_INTERVAL_HOURS}h 一次）</b>：读取 SQLite
 *       过去 7 天封口小时的<b>均值</b>（禁止依赖内存环形——重启会丢），
 *       {@code labelMax = max(Mean×3.0, 10000)}，一步 {@code AtomicReference.set}
 *       原子替换并落盘。</li>
 * </ol>
 *
 * <p><b>安全替换协议（硬约束）</b>：</p>
 * <ul>
 *   <li>聚合、乘法、库写全部在局部完成后，<b>唯一</b>的线上变更点是
 *       {@code dynamicLabelMax.set(newMax)} 一行——此前（含本次计算全程）推理与
 *       SGD 训练读到的都是旧值，损失函数与反归一化天然同尺；</li>
 *   <li>读侧每拍只 {@code get()} 一次快照，贯穿特征归一化与输出反归一化
 *       （同一次预测绝不会出现新旧两把尺混用）；</li>
 *   <li>异常兜底：聚合行不足、null、NaN、±Infinity、≤0 一律拒绝替换并 WARN，
 *       <b>沿用上一次成功极值</b>，绝不把 labelMax 写成 0/null；校正失败不推进
 *       {@code lastCalibrationTime}，下一拍自然重试。</li>
 * </ul>
 *
 * <p><b>重启恢复</b>：{@link #restoreFromStore()} 优先读 SQLite
 * （{@code label_max}/{@code last_calibration_time}/{@code history_start_time}）：
 * 冷启动期内继续冷逻辑；已冻结且距上次校正不足 7 天→直接使用库中极值；
 * 已满 7 天→下一拍触发滚动校正（时间对齐完全以落盘时间戳为准）。</p>
 *
 * <p>本类只在后台线程（守护虚拟线程 {@code mlp-label-calibration}、装配线程
 * 的 restore、测试驱动）调用，DNS 查询热路径零接触。</p>
 */
public final class CalibrationEngine {

    /** 冷启动窗口（小时）：需求 3 天 = 72h。 */
    public static final int COLD_START_HOURS = 72;
    /** 滚动校正间隔（小时）：需求 7 天 = 168h。 */
    public static final int ROLLING_INTERVAL_HOURS = 168;
    /** 冷启动极值余量系数：Peak×1.5。 */
    public static final double COLD_PEAK_FACTOR = 1.5D;
    /** 滚动校正系数：Mean×3.0（均值口径对单尖峰不敏感，3 倍覆盖正常波动）。 */
    public static final double ROLLING_MEAN_FACTOR = 3.0D;
    /** 兜底极值（防除零、防无流量环境退化）：需求 {@code Math.max(10000L, ...)}。 */
    public static final double FLOOR_LABEL_MAX = 10_000.0D;
    /** 冷启动刷新最少封口小时数：不足则继续沿用当前极值（开机头几拍数据尚浅）。 */
    public static final long MIN_COLD_ROWS = 6L;
    /** 滚动校正最少封口小时数：断电/异常致 7 天数据大面积缺失时"无法算出正确的平均值"，
     *  按需求回退沿用上一次成功极值，而不是拿半截窗口均值拉爆标尺。 */
    public static final long MIN_ROLLING_ROWS = 24L * 5L;
    /** 刷新循环唤醒间隔（毫秒）：状态机内部按小时窗口自判，60 秒轮询足够轻。 */
    static final long TICK_MS = 60_000L;

    /** 元数据键：当前生效的动态极值。 */
    public static final String META_KEY_LABEL_MAX = "label_max";
    /** 元数据键：首次冻结/最近一次滚动校正时间（epoch 毫秒）。 */
    public static final String META_KEY_LAST_CALIBRATION_TIME = "last_calibration_time";
    /** 元数据键：小时数据起点（epoch 毫秒，重启续算冷启动计时）。 */
    public static final String META_KEY_HISTORY_START_TIME = "history_start_time";

    /**
     * 校准数据源端口：SQLite 聚合与元数据 KV 读写（{@code SqlitePredictionAdapter} 实现）。
     * 读失败/无库必须返回 null——引擎按"数据不足→沿用上次极值"兜底，绝不猜值。
     */
    public interface CalibrationSource {
        /** 自 {@code sinceHour}（含，epoch 小时编号）以来的封口小时聚合；不可用返回 null。 */
        MetricsPredictView aggregateHourTrafficSince(long sinceHour);

        /** 读元数据键；缺失/存储不可用返回 null。 */
        Double readMeta(String key);

        /** 写元数据键（实现方自行消化存储异常并记日志，不得反噬校正链路）。 */
        void writeMeta(String key, double value, long nowMs);
    }

    /** 端口视图：与 storage 层 HourAggregate 解耦的最小三元组。 */
    public record MetricsPredictView(long rows, double maxCount, double meanCount) {
    }

    /** 纯内存降级源：无 SQLite 时状态机在本进程内照常运转，仅丧失持久化与重启恢复。 */
    public static final CalibrationSource MEMORY_ONLY = new CalibrationSource() {
        @Override
        public MetricsPredictView aggregateHourTrafficSince(long sinceHour) {
            return null;
        }

        @Override
        public Double readMeta(String key) {
            return null;
        }

        @Override
        public void writeMeta(String key, double value, long nowMs) {
            // 无持久化
        }
    };

    /** 单次 {@link #refreshIfNeeded()} 的动作结果（公开供测试断言与诊断）。 */
    public enum Action {
        /** 冷启动期内按 72h 窗口峰值刷新了极值。 */
        COLD_REFRESHED,
        /** 冷启动期内峰值未变（幂等拍）。 */
        COLD_KEEP,
        /** 数据不足以计算峰值：沿用当前极值，等待下一拍。 */
        COLD_INSUFFICIENT_DATA,
        /** 满 72h：首次冻结并落盘。 */
        FROZEN,
        /** 滚动校正触发并原子替换+落盘成功。 */
        ROLLING_APPLIED,
        /** 滚动窗口数据不可靠（null/行数不足/非法值）：沿用上次成功极值，推迟校正。 */
        ROLLING_DEFERRED,
        /** 冻结期满但不足 7 天。 */
        ROLLING_NOT_DUE
    }

    private final CalibrationSource source;
    private final LongSupplier epochMillis;

    /**
     * 动态极值唯一事实源（需求点名 {@code AtomicReference<Float>}）。
     * 绝对禁止对"正在使用中"的值做中途改写——
     * 新值在局部完整算出并守卫通过后，经 {@code set} 一步替换（需求硬约束）。
     */
    private final AtomicReference<Float> labelMaxRef;
    /** 是否已完成首次冻结（进入滚动校正期）。volatile：校正线程写、读线程可见。 */
    private volatile boolean isCalibrated;
    /** 首次冻结/最近一次成功滚动校正时间（epoch 毫秒）；0=未冻结。 */
    private volatile long lastCalibrationTimeMs;
    /** 小时数据起点：本进程观察到第一条封口数据的时刻或库内恢复值。 */
    private volatile long historyStartMs;

    private final java.util.concurrent.atomic.AtomicBoolean running =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    private volatile Thread worker;

    /**
     * @param fallbackLabelMax 无任何持久化/数据时的启动值（通常为模型静态 labelMax 或 5e6）
     * @param source           数据源端口；null 按 {@link #MEMORY_ONLY} 处理
     * @param epochMillis      墙钟毫秒源（测试注入可控时钟）
     */
    public CalibrationEngine(double fallbackLabelMax, CalibrationSource source,
                             LongSupplier epochMillis) {
        double initial = fallbackLabelMax;
        if (!Double.isFinite(initial) || initial <= 0.0) {
            initial = FLOOR_LABEL_MAX;
        }
        this.labelMaxRef = new AtomicReference<>((float) initial);
        this.source = source == null ? MEMORY_ONLY : source;
        this.epochMillis = epochMillis == null ? System::currentTimeMillis : epochMillis;
    }

    /** 当前生效极值（推理/训练消费入口；恒 ≥ FLOOR，绝不为 0/null——AtomicReference+守卫双保）。 */
    public float currentLabelMax() {
        return labelMaxRef.get();
    }

    /** 是否已冻结（进入滚动校正期）。 */
    public boolean isCalibrated() {
        return isCalibrated;
    }

    /** recent 校正时间（诊断/测试）。 */
    public long lastCalibrationTimeMs() {
        return lastCalibrationTimeMs;
    }

    /** 小时数据起点（诊断/测试）。 */
    public long historyStartMs() {
        return historyStartMs;
    }

    /**
     * 重启恢复（装配线程调用，须先于任何推理/训练）：
     * 优先读库三键；缺失则按"本进程首启"处理——极值沿用启动值、起点=now 并落盘。
     */
    public void restoreFromStore() {
        long now = epochMillis.getAsLong();
        Double storedMax = safeReadMeta(META_KEY_LABEL_MAX);
        if (storedMax != null && Double.isFinite(storedMax) && storedMax > 0.0) {
            labelMaxRef.set(storedMax.floatValue());
        }
        Double historyStart = safeReadMeta(META_KEY_HISTORY_START_TIME);
        if (historyStart != null && Double.isFinite(historyStart) && historyStart > 0.0) {
            historyStartMs = historyStart.longValue();
        } else {
            historyStartMs = now;
            safeWriteMeta(META_KEY_HISTORY_START_TIME, now, now);
        }
        Double lastCal = safeReadMeta(META_KEY_LAST_CALIBRATION_TIME);
        if (lastCal != null && Double.isFinite(lastCal) && lastCal > 0.0) {
            lastCalibrationTimeMs = lastCal.longValue();
            isCalibrated = true;
            // 若冻结后已跨过 7 天窗口，refreshIfNeeded 下一拍即补做滚动校正（需求点 4 第 3 条）
        }

    }

    /** 启动后台守护虚拟线程（先同步 restore，再进入小时级刷新循环；幂等）。 */
    public void start() {
        if (running.compareAndSet(false, true)) {
            restoreFromStore();
            worker = Thread.ofVirtual().name("mlp-label-calibration").start(this::runLoop);
        }
    }

    /** 停止循环（幂等，join 超时兜底）。 */
    public void close() {
        if (running.compareAndSet(true, false)) {
            Thread thread = worker;
            worker = null;
            if (thread != null) {
                thread.interrupt();
                try {
                    thread.join(3_000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private void runLoop() {
        while (running.get()) {
            try {
                refreshIfNeeded();
            } catch (RuntimeException e) {
                System.err.println("[WARN] labelMax 校准拍异常（沿用当前极值）: " + e.getMessage());
            }
            try {
                Thread.sleep(TICK_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    /**
     * 状态机单拍（公开便于测试直接驱动，无 sleep 依赖）。
     *
     * @return 本拍动作
     */
    public Action refreshIfNeeded() {
        long now = epochMillis.getAsLong();
        long sinceHour = (now - COLD_START_HOURS * 3_600_000L) / 3_600_000L;
        if (!isCalibrated) {
            if (now - historyStartMs < COLD_START_HOURS * 3_600_000L) {
                // ---- 冷启动期：每次计算过去 72h 峰值，未锁定，整点刷新 ----
                MetricsPredictView agg = safeAggregate(sinceHour);
                if (agg == null || agg.rows() < MIN_COLD_ROWS) {
                    return Action.COLD_INSUFFICIENT_DATA;
                }
                double candidate = sanitize(agg.maxCount * COLD_PEAK_FACTOR);
                float current = labelMaxRef.get();
                if (Math.abs(candidate - (double) current) < 0.5D) {
                    return Action.COLD_KEEP;
                }
                applyAndPersist(candidate, now, false);
                return Action.COLD_REFRESHED;
            }
            // ---- 满 72h：首次冻结。极值维持冻结前最后一拍的值并落盘 ----
            isCalibrated = true;
            applyAndPersist(labelMaxRef.get(), now, true);
            System.out.println("[INFO] labelMax 冷启动结束完成首次冻结: labelMax="
                    + labelMaxRef.get() + "，之后每 " + ROLLING_INTERVAL_HOURS + " 小时滚动校正");
            return Action.FROZEN;
        }
        // ---- 滚动校正期 ----
        long rollingDueMs = ROLLING_INTERVAL_HOURS * 3_600_000L;
        if (now - lastCalibrationTimeMs < rollingDueMs) {
            return Action.ROLLING_NOT_DUE;
        }
        MetricsPredictView week = safeAggregate((now - rollingDueMs) / 3_600_000L);
        if (week == null || week.rows() < MIN_ROLLING_ROWS || !Double.isFinite(week.meanCount())) {
            // 断电/异常丢数据致均值不可靠：沿用上一次成功的极值（绝不归零），不推进计时，下拍重试
            System.err.println("[WARN] 滚动校正窗口数据不足(rows="
                    + (week == null ? "null" : week.rows()) + ")，沿用上次极值 " + labelMaxRef.get());
            return Action.ROLLING_DEFERRED;
        }
        double candidate = sanitize(week.meanCount * ROLLING_MEAN_FACTOR);
        applyAndPersist(candidate, now, true);
        System.out.println("[INFO] labelMax 滚动校正完成：rows=" + week.rows()
                + " mean=" + (long) week.meanCount() + " → labelMax=" + candidate);
        return Action.ROLLING_APPLIED;
    }

    /** 聚合读（异常收敛为 null——由调用方走兜底路径）。 */
    private MetricsPredictView safeAggregate(long sinceHour) {
        try {
            return source.aggregateHourTrafficSince(sinceHour);
        } catch (RuntimeException e) {
            System.err.println("[WARN] labelMax 聚合查询失败: " + e.getMessage());
            return null;
        }
    }

    private Double safeReadMeta(String key) {
        try {
            return source.readMeta(key);
        } catch (RuntimeException e) {
            System.err.println("[WARN] labelMax 元数据读取失败(" + key + "): " + e.getMessage());
            return null;
        }
    }

    private void safeWriteMeta(String key, double value, long nowMs) {
        try {
            source.writeMeta(key, value, nowMs);
        } catch (RuntimeException e) {
            System.err.println("[WARN] labelMax 元数据写入失败(" + key + ")——内存状态仍有效: "
                    + e.getMessage());
        }
    }

    /** NaN/Infinity/≤0 一律钳到兜底极值——数学防溢出红线（反归一化永不出 0/负尺子）。 */
    private static double sanitize(double raw) {
        if (!Double.isFinite(raw) || raw <= 0.0) {
            return FLOOR_LABEL_MAX;
        }
        return Math.max(raw, FLOOR_LABEL_MAX);
    }

    /**
     * 唯一的线上变更点：新值已在局部算出并守卫，{@code set} 一步原子替换 + 落盘。
     * 调用前（含本方法内落盘期间）所有读线程拿到的仍是旧极值——一致性由
     * AtomicReference 的 write-once/read-once 语义保证。
     */
    private void applyAndPersist(double newLabelMax, long nowMs, boolean stampCalibration) {
        float sanitized = (float) sanitize(newLabelMax);
        labelMaxRef.set(sanitized);
        safeWriteMeta(META_KEY_LABEL_MAX, sanitized, nowMs);
        if (stampCalibration) {
            lastCalibrationTimeMs = nowMs;
            safeWriteMeta(META_KEY_LAST_CALIBRATION_TIME, nowMs, nowMs);
        }
    }
}