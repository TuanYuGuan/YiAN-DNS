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

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

/**
 * 小时级 7 维特征提取（全部完成 Min-Max 归一化后才允许进入 MLP）。
 *
 * <p><b>7 维定义</b>（题面"前序趋势(3)+日周期(2)+周周期(2)+历史同时段均值(1)"共 8 项，
 * 与"总共 7 维"存在计数冲突；本实现严格守 7 维，将前序趋势压缩为
 * "前 1 小时量 + 过去 3 小时均值"两项——均值与总量线性等价（总量 = 3×均值），信息无损，
 * 且保留了最强的一阶滞后特征）：</p>
 * <table border="1">
 *   <caption>特征布局</caption>
 *   <tr><th>下标</th><th>特征</th><th>取值</th></tr>
 *   <tr><td>0</td><td>prev1h</td><td>上一完整小时解析次数（trend 一阶滞后）</td></tr>
 *   <tr><td>1</td><td>recent3h_mean</td><td>过去 3 个小时解析次数的小时均值（前序趋势总量口径）</td></tr>
 *   <tr><td>2</td><td>sin_hour</td><td>sin(2π·hour/24)——23 点与 0 点在单位圆上相邻</td></tr>
 *   <tr><td>3</td><td>cos_hour</td><td>cos(2π·hour/24)</td></tr>
 *   <tr><td>4</td><td>sin_day</td><td>sin(2π·dayOfWeek/7)——周六与周日跨周末相邻</td></tr>
 *   <tr><td>5</td><td>cos_day</td><td>cos(2π·dayOfWeek/7)</td></tr>
 *   <tr><td>6</td><td>hist7d_avg</td><td>过去 7 天同一小时的平均解析次数</td></tr>
 * </table>
 *
 * <p><b>硬约束落点：</b></p>
 * <ul>
 *   <li>环状周期连续性：小时与星期一律走正余弦编码，任何代码路径不将原始
 *       0-23 / 1-7 整数直接喂给网络（红线）；</li>
 *   <li>冷启动降级：整库历史不足 7 天（{@code weekHistoryAvailable=false}）时，
 *       sin_day/cos_day 归一化位填 {@code 0}；"7 天同时段"任一槽缺失（不足 7 个样本）时
 *       hist7d_avg 填 {@code 0}。缺失的滞后小时同样按 0 处理，不虚构数据；</li>
 *   <li>归一化：逐特征 Min-Max 后钳制 [0,1]，区间由模型文件训练端统计常量提供，
 *       保证推理端与训练端用同一把尺。</li>
 * </ul>
 *
 * <p>本类只在后台线程（小时整点触发 / 重训练调度）调用，不在 DNS 查询热路径；
 * 时间换算允许使用 {@code java.time}。</p>
 */
public final class FeatureExtractor {

    /** 特征下标：上一小时解析次数。 */
    public static final int IDX_PREV_HOUR = 0;
    /** 特征下标：过去 3 小时小时均值。 */
    public static final int IDX_RECENT3H_MEAN = 1;
    /** 特征下标：sin(2π·hour/24)。 */
    public static final int IDX_SIN_HOUR = 2;
    /** 特征下标：cos(2π·hour/24)。 */
    public static final int IDX_COS_HOUR = 3;
    /** 特征下标：sin(2π·dayOfWeek/7)。 */
    public static final int IDX_SIN_DAY = 4;
    /** 特征下标：cos(2π·dayOfWeek/7)。 */
    public static final int IDX_COS_DAY = 5;
    /** 特征下标：过去 7 天同小时均值。 */
    public static final int IDX_HIST_AVG = 6;

    /** 小时数 → 完整周所需的历史跨度（7 天 × 24 小时）。 */
    public static final int WEEK_SPAN_HOURS = 168;

    /**
     * 只读小时查询视图：返回指定 epoch 小时桶（UTC 整点对齐）的总解析次数；
     * 数据缺失（超出环形缓冲/数据库窗口，或停机时段）必须返回负值——
     * 降级判断以"负值=缺失"为契约，禁止用 0 冒充缺失（0 是合法的"整点零流量"）。
     */
    public interface HourLookup {
        long countAt(long hourEpoch);
    }

    private FeatureExtractor() {
    }

    /**
     * 提取目标小时的 7 维特征并完成归一化，写入调用方复用的 {@code out}（零分配设计：
     * 推理线程持 ThreadLocal 缓冲反复调用本方法）。
     *
     * <p><b>动态标尺（本轮重构）</b>：三个计数类特征（idx 0/1/6）的 Min-Max 上界不再取
     * 模型静态 {@code inputMax}，而由调用方注入 {@code effectiveLabelMax}
     * （{@code CalibrationEngine.currentLabelMax()} 每拍读一次，同拍贯穿归一化/反归一化，
     * 保证滚动校正瞬间训练/推理两端同尺）。sin/cos 周期位仍用模型静态区间 [-1,1]。</p>
     *
     * @param targetHour             预测目标小时（epoch 小时桶，= 当前开放小时 + 1）
     * @param lookup                 历史小时流量只读视图
     * @param weekHistoryAvailable   是否已积累连续 ≥7 整天历史；false 时周周期两位填 0
     * @param model                  当前模型（周期特征 Min-Max 区间与 labelMin）
     * @param effectiveLabelMax      当前生效的动态极值（计数特征归一化上界，须为正有限值）
     * @param out                    长度必须 ≥ {@link MlpModel#INPUT_SIZE} 的输出缓冲，原地填充
     */
    public static void extractNormalized(long targetHour, HourLookup lookup,
                                         boolean weekHistoryAvailable,
                                         MlpModel model, double effectiveLabelMax,
                                         float[] out) {
        // ---- 1/2. 前序趋势：上一小时 + 过去 3 小时小时均值（动态标尺） ----
        long prev1 = lookup.countAt(targetHour - 1);
        long prev2 = lookup.countAt(targetHour - 2);
        long prev3 = lookup.countAt(targetHour - 3);
        out[IDX_PREV_HOUR] = model.normalizeCountFeature(prev1 < 0 ? 0 : prev1, effectiveLabelMax);
        double sum3 = 0.0;
        int present3 = 0;
        if (prev1 >= 0) {
            sum3 += prev1;
            present3++;
        }
        if (prev2 >= 0) {
            sum3 += prev2;
            present3++;
        }
        if (prev3 >= 0) {
            sum3 += prev3;
            present3++;
        }
        out[IDX_RECENT3H_MEAN] = model.normalizeCountFeature(
                present3 == 0 ? 0.0 : sum3 / present3, effectiveLabelMax);

        // ---- 3/4. 日周期正余弦编码（目标小时按系统时区折算，23→0 连续） ----
        LocalDateTime wall = LocalDateTime.ofInstant(
                Instant.ofEpochSecond(targetHour * 3600L), ZoneId.systemDefault());
        int hourOfDay = wall.getHour();
        double hourAngle = 2.0 * Math.PI * hourOfDay / 24.0;
        out[IDX_SIN_HOUR] = model.normalizeInput(Math.sin(hourAngle), IDX_SIN_HOUR);
        out[IDX_COS_HOUR] = model.normalizeInput(Math.cos(hourAngle), IDX_COS_HOUR);

        // ---- 5/6. 周周期正余弦编码；历史不足 7 天按冷启动降级填 0 ----
        if (weekHistoryAvailable) {
            // 星期映射：星期一=1 … 星期日=7 → %7 得 星期一=1 … 星期日=0，
            // 保证周六(6)→周日(0)→周一(1)在单位圆上依次相邻，跨周末无跳变
            int dayIndex = wall.getDayOfWeek().getValue() % 7;
            double dayAngle = 2.0 * Math.PI * dayIndex / 7.0;
            out[IDX_SIN_DAY] = model.normalizeInput(Math.sin(dayAngle), IDX_SIN_DAY);
            out[IDX_COS_DAY] = model.normalizeInput(Math.cos(dayAngle), IDX_COS_DAY);
        } else {
            out[IDX_SIN_DAY] = 0.0f;
            out[IDX_COS_DAY] = 0.0f;
        }

        // ---- 7. 过去 7 天同一小时的均值：逐天回看 24h 步长；不足 7 个样本填 0 ----
        double sum7 = 0.0;
        int present7 = 0;
        for (int day = 1; day <= 7; day++) {
            long count = lookup.countAt(targetHour - 24L * day);
            if (count >= 0) {
                sum7 += count;
                present7++;
            }
        }
        out[IDX_HIST_AVG] = present7 == 7
                ? model.normalizeCountFeature(sum7 / 7.0, effectiveLabelMax)
                : 0.0f;
    }
}