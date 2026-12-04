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

/**
 * 预测引擎的持久化联动端口（任务 2/3 之间的接缝）：
 * 整点封口 → 小时流量落库 → 触发下一小时预测 → 预测结果落库；
 * 置信度查询读「历史预测 vs 实际封口流量」配对样本。
 *
 * <p>装配层用 SQLite 实现（{@code SqlitePredictionAdapter}）；SQLite 不可用时
 * 注入 {@link #NOOP}——环形缓冲照常维护特征与 QPS 数据，仅停止持久化，
 * 推理链路完整可用（冷启动降级策略，符合"不阻断启动"总则）。</p>
 *
 * <p>本端口只被后台线程（采样环线程/预测兜底线程）调用，DNS 查询热路径零接触；
 * 实现内部允许 SQLite ReentrantLock 串行写。</p>
 */
public interface PredictionStore {

    /** 纯内存降级实现：不落库、无置信度样本。 */
    PredictionStore NOOP = new PredictionStore() {
        @Override
        public void saveHourTraffic(long sealedHour, long sealedCount) {
            // 无持久化：环形缓冲仍由采集器维护，重启即清空
        }

        @Override
        public void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                                   boolean warning, double confidence) {
            // 无持久化
        }

        @Override
        public Double recentConfidence() {
            return null;
        }
    };

    /**
     * 整点封口的小时流量落库（{@code metrics_hourly_traffic}，UPSERT 幂等）。
     * 由 {@link TimeSeriesCollector} 在锁外触发；实现方需自行消化存储异常。
     *
     * @param sealedHour  被封口的 epoch 小时桶
     * @param sealedCount 该小时总解析次数
     */
    void saveHourTraffic(long sealedHour, long sealedCount);

    /**
     * 预测结果落库（{@code metrics_prediction} 表，下一期前端画图数据源）。
     * 实现需吞掉持久化异常（预测可用性优先于落库）。
     */
    void savePrediction(long predictedAtMs, long targetHour, long predictedCount,
                        boolean warning, double confidence);

    /**
     * 用「目标小时已封口的历史预测 vs 实际流量」配对样本估计预测置信度。
     *
     * @return 0.5~0.99 区间两位小数；样本不足或存储不可用返回 null
     *         （服务侧按冷启动默认值兜底）
     */
    Double recentConfidence();
}