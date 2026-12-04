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

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 7 维特征提取测试：正余弦环状连续性（23→0 跨日、周日→周一跨周末）、
 * 冷启动降级（不足 7 天周特征与历史均值填 0）、Min-Max 区间钳制。
 */
class FeatureExtractorTest {

    /** 全缺失视图：count 特征自然降级 0，只考察周期编码位。 */
    private static final FeatureExtractor.HourLookup NOTHING = hour -> -1L;

    private static MlpModel model() throws IOException {
        return MlpModelLoader.loadDefault();
    }

    /** 构造"系统时区下指定钟点"的 epoch 小时号（取 2026-11-16 周一为基准日）。 */
    private static long hourAt(int dayOffset, int hour) {
        LocalDateTime base = LocalDateTime.of(2026, 11, 16, 0, 0);
        long epochSec = base.plusDays(dayOffset).plusHours(hour)
                .atZone(ZoneId.systemDefault()).toEpochSecond();
        return Math.floorDiv(epochSec, 3_600L);
    }

    /** 提取小时位编码 [sin,cos]。 */
    private static float[] hourEncoding(long targetHour, MlpModel m) {
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(targetHour, NOTHING, true, m, m.labelMax(), out);
        return new float[]{out[FeatureExtractor.IDX_SIN_HOUR], out[FeatureExtractor.IDX_COS_HOUR]};
    }

    private static float[] dayEncoding(long targetHour, MlpModel m) {
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(targetHour, NOTHING, true, m, m.labelMax(), out);
        return new float[]{out[FeatureExtractor.IDX_SIN_DAY], out[FeatureExtractor.IDX_COS_DAY]};
    }

    private static double chord(float[] a, float[] b) {
        double ds = a[0] - b[0];
        double dc = a[1] - b[1];
        return Math.sqrt(ds * ds + dc * dc);
    }

    /** 测试思路 1：23 点与 0 点环状连续——跨日相邻两点的弦距等于任意日内的相邻弦距。 */
    @Test
    void dailyCycleIsContinuousAcrossMidnight() throws IOException {
        MlpModel m = model();
        // 23:00 → 0:00（跨日）、0:00 → 1:00（日内）必须等距；等价于单位圆上每小时弦距恒定
        float[] h23 = hourEncoding(hourAt(0, 23), m);
        float[] h0 = hourEncoding(hourAt(1, 0), m);
        float[] h1 = hourEncoding(hourAt(1, 1), m);
        double crossMidnight = chord(h23, h0);
        double intraDay = chord(h0, h1);
        assertEquals(intraDay, crossMidnight, 1e-6,
                "23点与0点必须等价于日内相邻小时（禁止原始小时数导致 23→0 跳变 23 格）");
        // 对拉刻度自检：跨 12 小时的距离约为相邻距离的 12 倍附近（正弦弦距公式 2·sin(πΔ/24) 归一化后单调）
        float[] h12 = hourEncoding(hourAt(0, 12), m);
        assertTrue(chord(h0, h12) > 4 * chord(h0, h1), "相邻连续性不得以抹平日夜大周期为代价");
    }

    /** 测试思路 1（周位）：周日→周一跨周相邻，弦距与工作日日内相邻一致。 */
    @Test
    void weeklyCycleIsContinuousAcrossWeekend() throws IOException {
        MlpModel m = model();
        // 2026-11-16 是星期一；+6 天为星期日
        long monday = hourAt(7, 3);  // 下周一 03:00
        long sunday = hourAt(6, 3);  // 其前一日（周日）03:00
        long saturday = hourAt(5, 3);
        long tuesday = hourAt(8, 3);
        double crossWeek = chord(dayEncoding(sunday, m), dayEncoding(monday, m));
        double intraWeek = chord(dayEncoding(monday, m), dayEncoding(tuesday, m));
        assertEquals(intraWeek, crossWeek, 1e-6,
                "周日与周一必须相邻（禁止原始 7→1 跳变）");
        assertTrue(chord(dayEncoding(saturday, m), dayEncoding(monday, m)) > crossWeek,
                "非相邻日距离必须大于相邻日距离");
    }

    /** 冷启动降级：无周历史 → sin_day/cos_day/hist 三位全 0（需求原文"填 0"取归一化位 0）。 */
    @Test
    void coldStartDegradesWeeklyAndHistoricalToZero() throws IOException {
        MlpModel m = model();
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(hourAt(0, 5), NOTHING, false, m, m.labelMax(), out);
        assertEquals(0.0f, out[FeatureExtractor.IDX_SIN_DAY], 0.0f);
        assertEquals(0.0f, out[FeatureExtractor.IDX_COS_DAY], 0.0f);
        assertEquals(0.0f, out[FeatureExtractor.IDX_HIST_AVG], 0.0f);
        // 但日周期编码不受周历史开关影响（23→0 连续性与数据量无关）
        float[] h = hourEncoding(hourAt(0, 23), m);
        assertTrue(h[0] != 0.5f || h[1] != 0.5f, "小时编码位不应被误降级为 0");
    }

    /** 前序趋势与历史均值数值正确性 + 全特征 Min-Max [0,1] 区间。 */
    @Test
    void trendAndHistoricalAverageValuesAndRange() throws IOException {
        MlpModel m = model();
        long target = hourAt(20, 12);
        long prev = target - 1;
        final long p1 = 2_400_000L;
        final long p2 = 1_200_000L;
        final long p3 = 600_000L;
        FeatureExtractor.HourLookup lookup = hour -> {
            if (hour == prev) {
                return p1;
            }
            if (hour == prev - 1) {
                return p2;
            }
            if (hour == prev - 2) {
                return p3;
            }
            for (int day = 1; day <= 7; day++) {
                if (hour == target - 24L * day) {
                    return 1_000_000L; // 同小时历史：均值恰 100 万
                }
            }
            return -1L;
        };
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(target, lookup, true, m, m.labelMax(), out);
        double span = m.labelMax() - m.labelMin();
        assertEquals((double) p1 / span, out[FeatureExtractor.IDX_PREV_HOUR], 1e-4);
        assertEquals((p1 + p2 + p3) / 3.0 / span, out[FeatureExtractor.IDX_RECENT3H_MEAN], 1e-4);
        assertEquals(1_000_000.0 / span, out[FeatureExtractor.IDX_HIST_AVG], 1e-4);
        for (int i = 0; i < MlpModel.INPUT_SIZE; i++) {
            assertTrue(out[i] >= 0.0f && out[i] <= 1.0f, "特征 " + i + " 必须归一化进 [0,1]");
        }
    }

    /** 同小时历史缺一天 → histAvg 降级 0（宁缺毋滥，不拿 6 天均值冒充 7 天）。 */
    @Test
    void historicalAverageRequiresAllSevenDays() throws IOException {
        MlpModel m = model();
        long target = hourAt(20, 12);
        FeatureExtractor.HourLookup partial = hour -> {
            for (int day = 1; day <= 6; day++) {
                if (hour == target - 24L * day) {
                    return 1_000_000L;
                }
            }
            return -1L;
        };
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(target, partial, true, m, m.labelMax(), out);
        assertEquals(0.0f, out[FeatureExtractor.IDX_HIST_AVG], 0.0f);
    }

    /** 动态标尺：计数三位按注入 labelMax 折算（同拍快照语义，与周期位/降级位互不影响）。 */
    @Test
    void dynamicCapScalesCountFeaturesOnly() throws IOException {
        MlpModel m = model();
        long target = hourAt(20, 12);
        final long prev = 1_000_000L;
        FeatureExtractor.HourLookup lookup = hour -> {
            if (hour == target - 1 || hour == target - 2 || hour == target - 3) {
                return prev;
            }
            for (int day = 1; day <= 7; day++) {
                if (hour == target - 24L * day) {
                    return prev;
                }
            }
            return -1L;
        };
        float[] out = new float[MlpModel.INPUT_SIZE];
        FeatureExtractor.extractNormalized(target, lookup, true, m, 4_000_000.0f, out);
        // 上一小时/均值/历史均值三位 = 1M/4M = 0.25（而非模型静态 5M 尺下的 0.2）
        assertEquals(0.25f, out[FeatureExtractor.IDX_PREV_HOUR], 1e-5);
        assertEquals(0.25f, out[FeatureExtractor.IDX_RECENT3H_MEAN], 1e-5);
        assertEquals(0.25f, out[FeatureExtractor.IDX_HIST_AVG], 1e-5);
        // 周期位与非法标尺（≤0）行为：非法尺计数位全 0，绝不抛异常
        FeatureExtractor.extractNormalized(target, lookup, true, m, -1.0f, out);
        assertEquals(0.0f, out[FeatureExtractor.IDX_PREV_HOUR], 0.0f);
        assertTrue(out[FeatureExtractor.IDX_SIN_HOUR] >= 0.0f
                && out[FeatureExtractor.IDX_SIN_HOUR] <= 1.0f);
    }

    /** 墙钟小时折算自检：epoch 小时号 → 系统时区钟点（LocalDateTime 反推保证编码取的是本地钟点）。 */
    @Test
    void hourOfTargetResolvesWallClock() {
        long target = hourAt(0, 23);
        LocalDateTime wall = LocalDateTime.ofInstant(
                Instant.ofEpochSecond(target * 3600L), ZoneId.systemDefault());
        assertEquals(23, wall.getHour());
    }
}