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

package com.example.dns.web.system;

import com.example.dns.web.dto.SystemInfoDto;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemInfoSamplerTest {

    @Test
    void snapshotReportsUptimeThreadsAndHeap() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertTrue(info.uptimeMillis() > 0, "运行时间应大于 0");
        assertTrue(info.threadCount() > 0, "线程数应大于 0");
        assertTrue(info.heapUsedBytes() > 0, "堆内存应大于 0");
        assertTrue(info.heapMaxBytes() > 0, "堆上限应可读");
        assertTrue(info.stackUsedBytes() >= info.threadCount(), "栈内存按线程栈估算");
        assertTrue(info.directUsedBytes() >= 0, "直接内存不应为负");
    }

    @Test
    void gcStatisticsAreNonNegative() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertTrue(info.youngGcCount() >= 0);
        assertTrue(info.oldGcCount() >= 0);
        assertTrue(info.youngGcTimeMs() >= 0);
        assertTrue(info.oldGcTimeMs() >= 0);
        assertEquals(info.youngGcTimeMs() + info.oldGcTimeMs(), info.totalGcTimeMs());
        assertTrue(info.recentGcPauseMs() >= 0);
    }

    @Test
    void systemAndJavaRuntimePropertiesAreReported() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertFalse(info.osName().isBlank(), "系统名称不应为空");
        assertFalse(info.osArch().isBlank(), "系统架构不应为空");
        assertFalse(info.osVersion().isBlank(), "系统版本不应为空");

        String[] lines = info.javaVersion().split("\n", -1);
        assertEquals(3, lines.length, "Java 版本必须为三行");
        assertTrue(lines[0].startsWith("openjdk version \""), "首行应为 openjdk version");
        assertTrue(lines[1].contains("Runtime"), "第二行应为运行时环境");
        assertTrue(lines[2].contains("Server VM") || lines[2].contains("VM"), "第三行应为虚拟机信息");
    }

    @Test
    void loadValuesAreEitherAvailableOrMarkedUnavailable() {
        SystemInfoSampler sampler = new SystemInfoSampler();
        SystemInfoDto first = sampler.snapshot();
        SystemInfoDto second = sampler.snapshot();
        if (first.load1() < 0) {
            assertTrue(second.load1() < 0 && second.load5() < 0 && second.load15() < 0,
                    "负载不可用时三项应同为 -1");
        } else {
            assertFalse(first.load5() < 0, "负载可用时 Load5 不应为 N/A");
            assertFalse(first.load15() < 0, "负载可用时 Load15 不应为 N/A");
        }
    }

    @Test
    void releaseCodenameFollowsCoverageRange() {
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.0.0"));
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.0.4-Beta1"));
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.0-Beta1"), "1.1.0-Beta1 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.0-RC2"), "1.1.0-RC2 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5-Beta1"), "1.1.5-Beta1 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5-Beta2"), "1.1.5-Beta2 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5"), "1.1.5 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5-LTS.0"), "1.1.5-LTS.0 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-SNAPSHOT"), "1.2.0-SNAPSHOT 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-Beta.2"), "1.2.0-Beta.2 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-Beta.3"), "1.2.0-Beta.3 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-Beta.5"), "1.2.0-Beta.5 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-Beta.11"), "1.2.0-Beta.11 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-Beta.12"), "1.2.0-Beta.12 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-RC.1"), "1.2.0-RC.1 仍在代号区间（历史版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.0-RC.2"), "1.2.0-RC.2 仍在代号区间（当前主干版本）");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.20"));
        assertEquals("", SystemInfoSampler.releaseCodename("1.2.21"), "超出 1.0.0→1.2.20 区间无代号");
        assertEquals("", SystemInfoSampler.releaseCodename("2.0.0"));
        assertEquals("", SystemInfoSampler.releaseCodename(""));
        assertEquals("", SystemInfoSampler.releaseCodename("development"), "非语义版本无代号");
    }

    @Test
    void snapshotReportsVersionAndCodename() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertNotNull(info.version(), "version 字段必须存在");
        assertNotNull(info.codename(), "codename 字段必须存在");
        if (info.version().isBlank()) {
            assertTrue(info.codename().isBlank(), "classes 运行（无 manifest）时两者应同时为空串");
        } else {
            assertFalse(info.codename().isBlank(),
                    "1.0.x 处于代号覆盖区间，codename 必须与版本号同时给出: " + info.version());
        }
    }

    // ==================== 双 JVM GC 识别（classifyGc 纯函数模拟） ====================

    /**
     * 核心场景：模拟 OpenJ9 gencon —— GC Bean 名 "gencon" 没有 Young/Old 关键字，
     * 必须靠 Memory Pool 的 "nursery" 判定为分代，策略名标准化为 Gencon GC。
     */
    @Test
    void openJ9GenconWithNurseryPoolClassifiedAsGenerational() {
        var beans = List.of(new SystemInfoSampler.GcBeanStat("gencon", 135, 3400));
        var poolNames = List.of("nursery", "tenured");
        var result = SystemInfoSampler.classifyGc(beans, poolNames);

        assertTrue(result.isGenerational(), "OpenJ9 gencon + nursery 池必须识别为分代");
        assertEquals("Gencon GC", result.gcStrategy());
        assertEquals(135, result.totalCount());
        assertEquals(3400, result.totalTimeMs());
        assertEquals(0, result.youngCount(), "单 Bean 形态无分代计数数据源，young 退化为 0");
        assertEquals(135, result.oldCount(), "退化时全量计入 old，保持 total = young + old");
        assertEquals(135, result.youngCount() + result.oldCount());
    }

    /** OpenJ9 gencon 双 Bean 形态（Scavenge + Compact）：按 Bean 名精确分桶。 */
    @Test
    void openJ9GenconDualBeanSplitYoungAndOldByBeanName() {
        var beans = List.of(
                new SystemInfoSampler.GcBeanStat("Scavenge", 120, 2100),
                new SystemInfoSampler.GcBeanStat("Compact", 15, 1300));
        var result = SystemInfoSampler.classifyGc(beans, List.of("nursery", "tenured"));

        assertTrue(result.isGenerational());
        assertEquals("Gencon GC", result.gcStrategy());
        assertEquals(120, result.youngCount(), "Scavenge 归 young");
        assertEquals(2100, result.youngTimeMs());
        assertEquals(15, result.oldCount(), "Compact 归 old");
        assertEquals(1300, result.oldTimeMs());
        assertEquals(135, result.totalCount());
        assertEquals(3400, result.totalTimeMs());
    }

    /** OpenJ9 Balanced：Bean 名无 Young/Old、池名无 nursery → 非分代，全量累加为 total。 */
    @Test
    void openJ9BalancedWithoutNurseryIsNonGenerational() {
        var beans = List.of(new SystemInfoSampler.GcBeanStat("balanced", 40, 800));
        var result = SystemInfoSampler.classifyGc(beans, List.of("balanced heap"));

        assertFalse(result.isGenerational(), "Balanced 无 nursery 池应为非分代");
        assertEquals("OpenJ9 Balanced GC", result.gcStrategy());
        assertEquals(40, result.totalCount());
        assertEquals(800, result.totalTimeMs());
        assertEquals(0, result.youngCount());
        assertEquals(40, result.oldCount(), "非分代全量计入 old，保持不变式");
    }

    /** HotSpot ZGC：Bean 名不带分代字样、池名无 nursery → 非分代 + 低延迟策略 ZGC。 */
    @Test
    void hotSpotZgcAccumulatesTotalWithoutYoungOldSplit() {
        var beans = List.of(
                new SystemInfoSampler.GcBeanStat("ZGC Cycles", 12, 30),
                new SystemInfoSampler.GcBeanStat("ZGC Pauses", 12, 5));
        var result = SystemInfoSampler.classifyGc(beans, List.of("ZHeap"));

        assertFalse(result.isGenerational());
        assertEquals("ZGC", result.gcStrategy());
        assertEquals(24, result.totalCount(), "非分代累加所有 GC Bean");
        assertEquals(35, result.totalTimeMs());
        assertEquals(0, result.youngCount());
    }

    /** HotSpot G1：GC Bean 名含 Young/Old → 分代 + G1 GC，按 Bean 名分桶。 */
    @Test
    void hotSpotG1ClassifiedAsGenerationalByYoungOldNames() {
        var beans = List.of(
                new SystemInfoSampler.GcBeanStat("G1 Young Generation", 100, 500),
                new SystemInfoSampler.GcBeanStat("G1 Old Generation", 5, 300));
        var result = SystemInfoSampler.classifyGc(beans, List.of("G1 Eden Space", "G1 Old Gen"));

        assertTrue(result.isGenerational(), "G1 Young/Old Bean 名必须识别为分代");
        assertEquals("G1 GC", result.gcStrategy());
        assertEquals(100, result.youngCount());
        assertEquals(500, result.youngTimeMs());
        assertEquals(5, result.oldCount());
        assertEquals(300, result.oldTimeMs());
        assertEquals(105, result.totalCount());
    }

    /** JMX 不可用（空 GC Bean 列表）→ 兜底 Unknown GC，绝不抛异常。 */
    @Test
    void emptyBeansFallBackToUnknownGc() {
        var result = SystemInfoSampler.classifyGc(List.of(), List.of());
        assertEquals("Unknown GC", result.gcStrategy());
        assertFalse(result.isGenerational());
        assertEquals(0, result.totalCount());
        assertEquals(0, result.totalTimeMs());
    }

    /** classifyGc 对 null 输入（SecurityManager 拒绝等）不抛异常，返回兜底值。 */
    @Test
    void nullInputFallsBackToUnknownGcWithoutThrowing() {
        var result = SystemInfoSampler.classifyGc(null, null);
        assertEquals("Unknown GC", result.gcStrategy());
        assertFalse(result.isGenerational());
    }

    // ==================== snapshot 级 JVM/GC 身份字段 ====================

    @Test
    void snapshotReportsGcIdentityFields() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertFalse(info.jvmVendor().isBlank(), "jvmVendor 不应为空");
        assertFalse(info.gcStrategy().isBlank(), "gcStrategy 不应为空");
        assertFalse(info.gcStrategy().equals("Unknown GC")
                        && info.jvmVendor().equals("Unknown JVM"),
                "正常运行环境不应双双兜底为 Unknown");
        assertEquals(info.youngGcCount() + info.oldGcCount(), info.totalGcCount(),
                "totalGcCount 恒等于 young + old（两种模式统一不变式）");
        assertEquals(info.youngGcTimeMs() + info.oldGcTimeMs(), info.totalGcTimeMs());
    }

    @Test
    void jvmVendorMatchesCurrentRuntime() {
        String vmName = System.getProperty("java.vm.name", "").toLowerCase(java.util.Locale.ROOT);
        String vendor = new SystemInfoSampler().snapshot().jvmVendor();
        if (vmName.contains("openj9")) {
            assertTrue(vendor.equals("Eclipse OpenJ9") || vendor.equals("IBM Semeru"),
                    "OpenJ9 运行时应识别为 Eclipse OpenJ9 或 IBM Semeru，实际: " + vendor);
        } else if (vmName.contains("hotspot") || vmName.contains("openjdk") || vmName.contains("server vm")) {
            assertEquals("OpenJDK", vendor, "HotSpot 运行时应识别为 OpenJDK");
        }
    }

    // ==================== GC 名称标准化映射（后端统一出口） ====================

    @Test
    void standardizeGcNameMapsHotSpotStrategies() {
        assertEquals("G1 GC", SystemInfoSampler.standardizeGcName("g1 young generation"));
        assertEquals("G1 GC", SystemInfoSampler.standardizeGcName("G1 Young Generation"), "匹配忽略大小写");
        assertEquals("ZGC", SystemInfoSampler.standardizeGcName("zgc"));
        assertEquals("ZGC", SystemInfoSampler.standardizeGcName("ZGC Cycles"));
        assertEquals("Shenandoah GC", SystemInfoSampler.standardizeGcName("shenandoah"));
        assertEquals("Shenandoah GC", SystemInfoSampler.standardizeGcName("Shenandoah Pauses"));
        assertEquals("Parallel GC", SystemInfoSampler.standardizeGcName("parallel scavenge"));
        assertEquals("Parallel GC", SystemInfoSampler.standardizeGcName("PS Scavenge"));
    }

    @Test
    void standardizeGcNameMapsOpenJ9Strategies() {
        assertEquals("OpenJ9 Balanced GC", SystemInfoSampler.standardizeGcName("partial gc"));
        assertEquals("OpenJ9 Balanced GC", SystemInfoSampler.standardizeGcName("balanced"));
        assertEquals("Gencon GC", SystemInfoSampler.standardizeGcName("gencon"));
        assertEquals("Metronome GC", SystemInfoSampler.standardizeGcName("metronome"));
    }

    /** 兜底：仅 gc → GC 全局替换 + 首字母大写，且已标准名不得二次膨胀（"ZGC" ≠ "ZGCGC"）。 */
    @Test
    void standardizeGcNameFallbackReplacesGcAndCapitalizesWithoutDoubling() {
        assertEquals("Parallel GC", SystemInfoSampler.standardizeGcName("parallel gc"));
        assertEquals("Unsupported GC", SystemInfoSampler.standardizeGcName("unsupported gc"));
        assertEquals("Epsilon", SystemInfoSampler.standardizeGcName("epsilon"));
        assertEquals("ZGC", SystemInfoSampler.standardizeGcName("ZGC"));
        assertEquals("Unknown GC", SystemInfoSampler.standardizeGcName(null), "空值回落兜底名称");
        assertEquals("Unknown GC", SystemInfoSampler.standardizeGcName("   "), "空白回落兜底名称");
    }

    /** 兜底分支（无任何已识别关键字）返回的裸 Bean 名同样必须经过标准化。 */
    @Test
    void fallbackGcStrategyIsStandardized() {
        var result = SystemInfoSampler.classifyGc(
                List.of(new SystemInfoSampler.GcBeanStat("epsilon", 1, 2)), List.of());
        assertEquals("Epsilon", result.gcStrategy());
    }

    // ==================== OpenJ9 吞吐导向策略消歧（Semeru 21 实测 optthruput / optavgpause 形态） ====================

    /**
     * 实测：optthruput / optavgpause 仅上报单 collector "global"，池无 nursery。
     * 修复前落兜底输出裸名 "Global"（与真 balanced 双 Bean 形态易混淆）→ 现必须消歧为
     * "OpenJ9 Global GC"，且该名字不得命中前端低延迟白名单（本轮只消歧、不扩标签）。
     */
    @Test
    void openJ9GlobalCollectorBeanNormalizedToDisambiguatedName() {
        var beans = List.of(new SystemInfoSampler.GcBeanStat("global", 7, 120));
        var pools = List.of("class storage", "tenured-SOA", "tenured-LOA", "JIT code cache");
        var result = SystemInfoSampler.classifyGc(beans, pools);

        assertFalse(result.isGenerational(), "optthruput 无 nursery 池 → 非分代");
        assertEquals("OpenJ9 Global GC", result.gcStrategy(),
                "单 global Bean 必须标准化为消歧名，不得保留裸兜底名 Global");
        assertEquals(7, result.totalCount());
        assertEquals(120, result.totalTimeMs());
        assertEquals(7, result.oldCount(), "非分代全量计入 old，保持 total = young + old 不变式");
        assertEquals(0, result.youngCount());
        assertFalse(frontendLowLatencyWordHit(result.gcStrategy()),
                "消歧名不得命中前端标签白名单（zgc|shenandoah|balanced|metronome）——STW 型不误标");
    }

    /**
     * 实测：真 balanced 为双 Bean "partial gc" + "global garbage collect"、池为 balanced-*(无 nursery)。
     * 必须继续由具名分支产出 "OpenJ9 Balanced GC"（分代=false，命中白词 → 前端显示低延迟标签——
     * 既有行为固化，防消歧分支误伤）。
     */
    @Test
    void openJ9BalancedRealBeanNamesRemainLowLatencyEligible() {
        var beans = List.of(
                new SystemInfoSampler.GcBeanStat("partial gc", 40, 800),
                new SystemInfoSampler.GcBeanStat("global garbage collect", 5, 200));
        var pools = List.of("balanced-eden", "balanced-survivor", "balanced-old", "balanced-reserved");
        var result = SystemInfoSampler.classifyGc(beans, pools);

        assertFalse(result.isGenerational(), "balanced 池名无 nursery 词 → 非分代");
        assertEquals("OpenJ9 Balanced GC", result.gcStrategy(),
                "真 balanced 形态必须命中 partial gc 具名分支，不得落入单 global 消歧分支");
        assertTrue(frontendLowLatencyWordHit(result.gcStrategy()),
                "balanced 标准名命中前端白名单（标签行为与既有一致）");
        assertEquals(45, result.totalCount());
        assertEquals(1000, result.totalTimeMs());
    }

    /**
     * 实测：默认策略形态 scavenge + global 双 Bean + nursery-allocate/survivor 池
     * → 仍判分代、输出 Gencon GC；消歧分支（单 Bean 守卫）绝不能误伤双 Bean 形态。
     * gencon 分代+名单外 → 不打低延迟标签（API-Server 既定口径：gencon 不属于低延迟矩阵）。
     */
    @Test
    void openJ9DefaultPolicyShapeStillResolvesToGencon() {
        var beans = List.of(
                new SystemInfoSampler.GcBeanStat("scavenge", 120, 450),
                new SystemInfoSampler.GcBeanStat("global", 8, 600));
        var pools = List.of("nursery-allocate", "nursery-survivor", "tenured-SOA", "tenured-LOA");
        var result = SystemInfoSampler.classifyGc(beans, pools);

        assertTrue(result.isGenerational(), "默认形态含 nursery 池 → 分代");
        assertEquals("Gencon GC", result.gcStrategy(), "双 Bean 形态不得落入单 global 消歧分支");
        assertEquals(120, result.youngCount(), "scavenge 归 young");
        assertEquals(8, result.oldCount(), "global 归 old");
        assertFalse(frontendLowLatencyWordHit(result.gcStrategy()), "gencon 非低延迟（既定矩阵）");
    }

    /**
     * 等价复刻前端 SettingsPanel.vue#isLowLatencyGc 的白名单正则词集
     * （分代前提 isGenerational 由各用例单独断言；isGenerational=true 时前端短路不打标）。
     */
    private static boolean frontendLowLatencyWordHit(String gcStrategy) {
        String text = gcStrategy.toLowerCase(java.util.Locale.ROOT);
        return text.contains("zgc") || text.contains("shenandoah")
                || text.contains("balanced") || text.contains("metronome");
    }
}