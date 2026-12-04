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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * 在线学习训练集构建器：把 SQLite 读回的「epoch 小时桶 → 解析次数」映射转成
 * 与线上推理<b>完全同一特征管线</b>的归一化样本，杜绝训练/推理分布错位。
 *
 * <p>样本定义：对每个已封口小时 t，特征 = {@link FeatureExtractor#extractNormalized}
 * （只看 t-1 之前的数据，与线上一致），标签 = t 的真实解析次数归一化值
 * （与线上"预测该小时总量"的目标同一把尺）。23:59 跨日连续性由正余弦编码天然保证。</p>
 *
 * <p><b>完整性门槛</b>：只有当 t-1..t-3 与 t-24..t-168（7 天同时段）全部在场时
 * 才收录该样本——带降级 0 的训练样本会教网络"周期特征无意义"，污染线上模型；
 * 冷启动期由 {@code MIN_TRAIN_SAMPLES} 门槛整体挡住训练，宁可不学、不可学错。</p>
 */
public final class TrainingDataBuilder {

    /**
     * 训练集。
     *
     * @param xs [n][7] 归一化特征（与推理端 Min-Max 同尺）
     * @param ys [n] 归一化标签（真实小时解析量 → [0,1]）
     */
    public record Dataset(float[][] xs, float[] ys) {
    }

    private TrainingDataBuilder() {
    }

    /**
     * 构建训练样本集。
     *
     * <p><b>动态标尺</b>：{@code effectiveLabelMax} 必须来自调用方的<b>同拍快照</b>
     * （{@code engine.currentLabelMax()}：特征三个计数位归一化与标签归一化共用此值，
     * 与推理端反归一化严格同尺——滚动校正在建集与训练之间替换标尺时，
     * 本轮训练结果整体仍对应构建拍的那把尺，SGD 全程不混用两把尺）。</p>
     *
     * @param model             当前模型（周期特征 Min-Max 区间与标签下界）
     * @param history           小时桶 → 解析次数（只含已完整封口的小时）
     * @param wallHour          当前墙钟开放小时（其数据不完整，不收录为样本）
     * @param minSamples        最少样本数门槛
     * @param effectiveLabelMax 当前生效的动态极值（须为正有限值；非法回落模型静态 labelMax）
     * @return 训练集；有效样本不足返回 null（调用方跳过本轮训练）
     */
    public static Dataset build(MlpModel model, Map<Long, Long> history,
                                long wallHour, int minSamples, double effectiveLabelMax) {
        if (history == null || history.size() < minSamples) {
            return null;
        }
        double countCap = effectiveLabelMax;
        if (!Double.isFinite(countCap) || countCap <= model.labelMin()) {
            countCap = model.labelMax();   // 脏标尺回落静态值，绝不让非法窗进样本
        }
        // TreeMap 升序：样本顺序稳定，训练可复现
        Map<Long, Long> sorted = new TreeMap<>(history);

        /** 特征视图：直接查库表映射；桶号非正或缺失 → -1（HourLookup 哨兵契约）。 */
        FeatureExtractor.HourLookup lookup = hourEpoch -> {
            Long value = sorted.get(hourEpoch);
            return value == null || value < 0 ? -1L : value;
        };

        List<float[]> featureRows = new ArrayList<>();
        List<Float> labelValues = new ArrayList<>();
        float[] buffer = new float[MlpModel.INPUT_SIZE];
        for (Map.Entry<Long, Long> entry : sorted.entrySet()) {
            long hour = entry.getKey();
            long count = entry.getValue();
            if (hour >= wallHour || count < 0) {
                // 开放小时（数据未封口）与异常值不进训练集
                continue;
            }
            // 完整性检查：前 3 小时滞后 + 7 天同时段全部在场，否则该样本降级位不可信
            if (!allPresent(sorted, hour - 1) || !allPresent(sorted, hour - 2)
                    || !allPresent(sorted, hour - 3)) {
                continue;
            }
            boolean weekComplete = true;
            for (int day = 1; day <= 7; day++) {
                if (!allPresent(sorted, hour - 24L * day)) {
                    weekComplete = false;
                    break;
                }
            }
            if (!weekComplete) {
                continue;
            }
            FeatureExtractor.extractNormalized(hour, lookup, true, model, countCap, buffer);
            float[] copy = new float[MlpModel.INPUT_SIZE];
            for (int i = 0; i < MlpModel.INPUT_SIZE; i++) {
                copy[i] = buffer[i];
            }
            double span = countCap - model.labelMin();
            double normalized = span <= 0.0 ? 0.0 : (count - model.labelMin()) / span;
            if (normalized < 0.0) {
                normalized = 0.0;
            } else if (normalized > 1.0) {
                normalized = 1.0;
            }
            featureRows.add(copy);
            labelValues.add((float) normalized);
        }
        if (featureRows.size() < minSamples) {
            return null;
        }
        float[][] xs = new float[featureRows.size()][];
        float[] ys = new float[labelValues.size()];
        for (int i = 0; i < featureRows.size(); i++) {
            xs[i] = featureRows.get(i);
            ys[i] = labelValues.get(i).floatValue();
        }
        return new Dataset(xs, ys);
    }

    private static boolean allPresent(Map<Long, Long> map, long hour) {
        Long value = map.get(hour);
        return value != null && value >= 0;
    }
}