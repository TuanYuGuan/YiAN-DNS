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

import java.lang.management.BufferPoolMXBean;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryUsage;
import java.lang.management.OperatingSystemMXBean;
import java.lang.management.RuntimeMXBean;
import java.lang.management.ThreadMXBean;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;


/**
 * 运行时状态采样器：仅使用 JDK 自带的 java.lang.management 实现，不引入任何第三方库。
 * <ul>
 *   <li>系统负载：{@link OperatingSystemMXBean#getSystemLoadAverage()} 不可用时（如 Windows 返回 -1）</li>
 *   <li>Load5 / Load15：以 3 秒采样点做指数加权移动平均（窗口 5 / 15 分钟）</li>
 *   <li>栈内存：按“线程数 × 单线程栈大小”估算，栈大小优先取 -Xss / -XX:ThreadStackSize</li>
 *   <li>直接内存：JDK BufferPoolMXBean 中名为 direct 的池</li>
 *   <li>停顿时间：相邻两次采样之间累计 GC 耗时增量（即最近一个刷新周期的真实停顿）</li>
 * </ul>
 */
public final class SystemInfoSampler {

    private static final long DEFAULT_STACK_BYTES = 1024L * 1024L;
    private static final String MAX_DIRECT_MEMORY = "-XX:MaxDirectMemorySize=";
    private static final String THREAD_STACK_SIZE = "-XX:ThreadStackSize=";

    /** JVM 种类（进程内不变，启动识别一次）：OpenJDK / IBM Semeru / Eclipse OpenJ9 / Unknown JVM。 */
    private static final String JVM_VENDOR = resolveJvmVendor();

    private double load1 = -1d;
    private double load5 = -1d;
    private double load15 = -1d;
    private long lastSampleNanos = -1L;
    private long lastTotalGcTimeMs = -1L;

    public synchronized SystemInfoDto snapshot() {
        long nowNanos = System.nanoTime();
        RuntimeMXBean runtime = ManagementFactory.getRuntimeMXBean();
        ThreadMXBean threadBean = ManagementFactory.getThreadMXBean();
        OperatingSystemMXBean osBean = ManagementFactory.getOperatingSystemMXBean();
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();

        int threadCount = Math.max(threadBean.getThreadCount(), 1);
        long stackUsedBytes = stackBytesPerThread(runtime) * threadCount;
        long directUsedBytes = directUsedBytes();
        long directMaxBytes = maxDirectMemoryBytes(runtime);

        GcClassification gc = classifyFromPlatform();
        long recentPauseMs = lastTotalGcTimeMs < 0L ? 0L : Math.max(0L, gc.totalTimeMs() - lastTotalGcTimeMs);
        lastTotalGcTimeMs = gc.totalTimeMs();

        updateLoad(osBean, nowNanos);

        String releaseVersion = releaseVersion();
        return new SystemInfoDto(
                Math.max(runtime.getUptime(), 0L),
                threadCount,
                load1,
                load5,
                load15,
                Math.max(heap.getUsed(), 0L),
                heap.getMax(),
                Math.max(stackUsedBytes, 0L),
                directUsedBytes,
                directMaxBytes,
                gc.youngCount(),
                gc.oldCount(),
                gc.youngTimeMs(),
                gc.oldTimeMs(),
                recentPauseMs,
                gc.totalTimeMs(),
                gc.totalCount(),
                JVM_VENDOR,
                gc.gcStrategy(),
                gc.isGenerational(),
                systemProperty("os.name", ""),
                systemProperty("os.version", ""),
                systemProperty("os.arch", ""),
                javaVersionInfo(),
                releaseVersion,
                releaseCodename(releaseVersion));
    }

    /** 当前网关版本号：取 manifest 的 Implementation-Version（与启动横幅同源）；classes 下为空串。 */
    private static String releaseVersion() {
        String version = SystemInfoSampler.class.getPackage().getImplementationVersion();
        return version == null || version.isBlank() ? "" : version.trim();
    }

    static final String RELEASE_CODENAME = "Marhaba";

    /**
     * 版本号落在发行版代号覆盖区间（1.0.0 → 1.2.20）时返回代号，否则返回空串。
     * <p>区间与代号必须与 dns-proxy 的 DnsGatewayApplication.releaseCodename 保持同源。</p>
     */
    static String releaseCodename(String version) {
        if (version == null || version.isBlank()) {
            return "";
        }
        int dash = version.indexOf('-');
        String core = dash >= 0 ? version.substring(0, dash) : version;
        String[] parts = core.split("\\.");
        if (parts.length != 3) {
            return "";
        }
        try {
            int major = Integer.parseInt(parts[0].trim());
            int minor = Integer.parseInt(parts[1].trim());
            int patch = Integer.parseInt(parts[2].trim());
            boolean inRange = major == 1 && (minor < 2 || (minor == 2 && patch <= 20));
            return inRange ? RELEASE_CODENAME : "";
        } catch (NumberFormatException e) {
            return "";
        }
    }

    /**
     * 按 {@code java -version} 控制台输出的三行格式组装 Java 运行时信息：
     * 第一行由 java.version + java.vendor 组合，第二行取 java.runtime.name/version，
     * 第三行由 java.vm.name + java.vm.version 组合。
     */
    private static String javaVersionInfo() {
        String version = systemProperty("java.version", "");
        String vendor = systemProperty("java.vendor", "");
        String runtimeName = systemProperty("java.runtime.name", "OpenJDK Runtime Environment");
        String runtimeVersion = systemProperty("java.runtime.version", version);
        String vmName = systemProperty("java.vm.name", "OpenJDK 64-Bit Server VM");
        String vmVersion = systemProperty("java.vm.version", version);
        String vmInfo = systemProperty("java.vm.info", "");

        StringBuilder text = new StringBuilder(160);
        text.append("openjdk version \"").append(version).append('"');
        if (!vendor.isEmpty()) {
            text.append(' ').append(vendor);
        }
        text.append('\n').append(runtimeName).append(' ').append(runtimeVersion);
        text.append('\n').append(vmName).append(' ').append(vmVersion);
        if (!vmInfo.isEmpty()) {
            text.append(" (").append(vmInfo.replaceAll("\\s+", " ").trim()).append(')');
        }
        return text.toString();
    }

    private static String systemProperty(String key, String fallback) {
        String value = System.getProperty(key);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private void updateLoad(OperatingSystemMXBean osBean, long nowNanos) {
        double sample = osBean.getSystemLoadAverage();
        if (sample < 0d) {
            load1 = -1d;
            load5 = -1d;
            load15 = -1d;
            lastSampleNanos = -1L;
            return;
        }
        if (lastSampleNanos < 0L) {
            load1 = sample;
            load5 = sample;
            load15 = sample;
        } else {
            double elapsedSeconds = Math.max(0.001d, (nowNanos - lastSampleNanos) / 1_000_000_000d);
            load1 = ema(load1, sample, elapsedSeconds, 60d);
            load5 = ema(load5, sample, elapsedSeconds, 300d);
            load15 = ema(load15, sample, elapsedSeconds, 900d);
        }
        lastSampleNanos = nowNanos;
    }

    private static double ema(double previous, double sample, double elapsedSeconds, double windowSeconds) {
        double alpha = 1d - Math.exp(-elapsedSeconds / windowSeconds);
        return previous + (sample - previous) * alpha;
    }

    private static long directUsedBytes() {
        List<BufferPoolMXBean> pools = ManagementFactory.getPlatformMXBeans(BufferPoolMXBean.class);
        long used = 0L;
        for (BufferPoolMXBean pool : pools) {
            if ("direct".equalsIgnoreCase(pool.getName())) {
                used += Math.max(pool.getMemoryUsed(), 0L);
            }
        }
        return used;
    }

    private static boolean isYoungCollector(String name) {
        String normalized = name == null ? "" : name.toLowerCase(Locale.ROOT);
        return normalized.contains("young")
                || normalized.contains("scavenge")
                || normalized.contains("copy")
                || normalized.contains("parnew")
                || normalized.contains("defnew")
                || normalized.contains("def new");
    }

    private static String normalize(String name) {
        return name == null ? "" : name.toLowerCase(Locale.ROOT);
    }

    // ==================== 双 JVM（HotSpot / OpenJ9）GC 识别引擎 ====================

    /** GC Bean 采样：名称 + 累计次数/时间（从 GarbageCollectorMXBean 提取，便于单测构造模拟数据）。 */
    record GcBeanStat(String name, long count, long timeMs) {
    }

    /**
     * GC 识别结果：策略名 + 分代属性 + Young/Old 分桶统计。
     * <p>不变式：totalCount = youngCount + oldCount、totalTimeMs = youngTimeMs + oldTimeMs
     * （非分代时全量计入 old，保持与既有 totalGcTimeMs 口径一致）。</p>
     */
    record GcClassification(
            String gcStrategy,
            boolean isGenerational,
            long youngCount,
            long youngTimeMs,
            long oldCount,
            long oldTimeMs,
            long totalCount,
            long totalTimeMs) {

        /** JMX 不可用 / 输入非法 / 任何异常的统一兜底。 */
        static final GcClassification UNKNOWN =
                new GcClassification("Unknown GC", false, 0L, 0L, 0L, 0L, 0L, 0L);
    }

    /**
     * 双 JVM GC 识别核心（纯函数，不触碰 JMX，便于单测模拟 OpenJ9 gencon 等形态）。
     *
     * <p>分代判定（Review 红线）：</p>
     * <ol>
     *   <li>HotSpot：GC Bean 名称含 "Young" / "Old"（如 G1 Young Generation）→ 分代；
     *       兼容历史 young collector 名（Scavenge/Copy/ParNew/DefNew），避免 Parallel/CMS 被误判为非分代</li>
     *   <li>OpenJ9：Memory Pool 名称含 "nursery" 或 "scavenge" → 分代（GC Bean 名 gencon/balanced
     *       没有 Young/Old 关键字，必须靠池名判定；MemoryPoolMXBean 仅提供名称，无回收计数 API）</li>
     *   <li>两者皆无（ZGC / Shenandoah / Balanced / Metronome）→ 非分代，
     *       累加所有 GC Bean 为总次数/总时间</li>
     * </ol>
     */
    static GcClassification classifyGc(List<GcBeanStat> gcBeans, List<String> poolNames) {
        try {
            if (gcBeans == null || gcBeans.isEmpty()) {
                return GcClassification.UNKNOWN;
            }
            List<String> pools = poolNames == null ? List.of() : poolNames;

            // 判定 1：HotSpot 分代 —— GC Bean 名含 Young/Old 或历史 young collector 关键字
            boolean hotspotGenerational = false;
            for (GcBeanStat bean : gcBeans) {
                String name = normalize(bean.name());
                if (name.contains("young") || name.contains("old") || isYoungCollector(bean.name())) {
                    hotspotGenerational = true;
                    break;
                }
            }
            // 判定 2：OpenJ9 分代 —— Memory Pool 名含 nursery / scavenge
            boolean nurseryPool = false;
            for (String poolName : pools) {
                String name = normalize(poolName);
                if (name.contains("nursery") || name.contains("scavenge")) {
                    nurseryPool = true;
                    break;
                }
            }
            boolean generational = hotspotGenerational || nurseryPool;
            String strategy = resolveGcStrategy(gcBeans, nurseryPool);

            if (!generational) {
                // 非分代（ZGC/Shenandoah/Balanced/Metronome）：全量累加为总次数/总时间；
                // young/old 不具语义，计入 old 以保持 total = young + old 不变式
                long oldCount = 0L;
                long oldTimeMs = 0L;
                for (GcBeanStat bean : gcBeans) {
                    oldCount += Math.max(bean.count(), 0L);
                    oldTimeMs += Math.max(bean.timeMs(), 0L);
                }
                return new GcClassification(strategy, false, 0L, 0L, oldCount, oldTimeMs, oldCount, oldTimeMs);
            }

            // 分代：优先按 GC Bean 名分桶（HotSpot 形态：Young/Old Bean，或 Scavenge/Compact 双 Bean）
            boolean hasYoungBean = false;
            for (GcBeanStat bean : gcBeans) {
                if (isYoungCollector(bean.name())) {
                    hasYoungBean = true;
                    break;
                }
            }
            long youngCount = 0L;
            long youngTimeMs = 0L;
            long oldCount = 0L;
            long oldTimeMs = 0L;
            if (hasYoungBean) {
                for (GcBeanStat bean : gcBeans) {
                    long count = Math.max(bean.count(), 0L);
                    long timeMs = Math.max(bean.timeMs(), 0L);
                    if (isYoungCollector(bean.name())) {
                        youngCount += count;
                        youngTimeMs += timeMs;
                    } else {
                        oldCount += count;
                        oldTimeMs += timeMs;
                    }
                }
            } else {
                // OpenJ9 单 Bean "gencon" 形态：JMX 无按分代拆分的计数数据源
                // （MemoryPoolMXBean 无 collectionCount/collectionTime API），退化为 young=0、old=总量
                for (GcBeanStat bean : gcBeans) {
                    oldCount += Math.max(bean.count(), 0L);
                    oldTimeMs += Math.max(bean.timeMs(), 0L);
                }
            }
            return new GcClassification(strategy, true, youngCount, youngTimeMs,
                    oldCount, oldTimeMs, youngCount + oldCount, youngTimeMs + oldTimeMs);
        } catch (Throwable t) {
            // JMX 不可用 / SecurityManager 拒绝 / 任何异常一律兜底，绝不向外抛
            return GcClassification.UNKNOWN;
        }
    }

    /**
     * GC 名称标准化映射（后端唯一展示出口）：
     * 先对原始名称做 {@code toLowerCase()} 匹配已知策略，命中即返回固定标准串，
     * 严禁对原串整体 {@code toUpperCase()}（否则 "zgc" 可能被拼成 "ZGCGC"）；
     * 未命中才走兜底——仅将 {@code gc} 全局替换为 {@code GC} 并保证首字母大写。
     */
    static String standardizeGcName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return "Unknown GC";
        }
        String key = rawName.trim().toLowerCase(Locale.ROOT);
        // OpenJ9：partial gc 与 balanced 同属 Balanced 策略族
        if (key.contains("partial gc") || key.contains("balanced")) {
            return "OpenJ9 Balanced GC";
        }
        if (key.contains("metronome")) {
            return "Metronome GC";
        }
        if (key.contains("gencon")) {
            return "Gencon GC";
        }
        // HotSpot
        if (key.contains("g1 young generation")) {
            return "G1 GC";
        }
        if (key.contains("zgc")) {
            return "ZGC";
        }
        if (key.contains("shenandoah")) {
            return "Shenandoah GC";
        }
        if (key.contains("parallel scavenge") || key.contains("ps scavenge")) {
            return "Parallel GC";
        }
        // 兜底：仅 gc → GC 全局替换 + 首字母大写，保留原串其余大小写形态
        String replaced = rawName.trim().replaceAll("(?i)gc", "GC");
        return Character.toUpperCase(replaced.charAt(0)) + replaced.substring(1);
    }

    /**
     * 从 GC Bean 名称解析人类可读策略名（优先级从高到低）：
     * OpenJ9 特异词（gencon/balanced/metronome）→ HotSpot 特异词（ZGC/Shenandoah/G1/CMS/Parallel/Serial）
     * → OpenJ9 gencon 双 Bean 形态（Scavenge+Compact）→ nursery 池红线回落 "Gencon GC" → 首个 Bean 名 → Unknown GC。
     * <p>所有返回值均经 {@link #standardizeGcName(String)} 输出标准展示名。</p>
     */
    static String resolveGcStrategy(List<GcBeanStat> gcBeans, boolean nurseryPool) {
        StringBuilder joined = new StringBuilder();
        for (GcBeanStat bean : gcBeans) {
            if (joined.length() > 0) {
                joined.append(' ');
            }
            joined.append(normalize(bean.name()));
        }
        String names = joined.toString();

        // OpenJ9：GC Bean 名即策略，没有 Young/Old 关键字
        if (names.contains("metronome")) {
            return standardizeGcName("metronome");
        }
        if (names.contains("partial gc") || names.contains("balanced")) {
            return standardizeGcName("partial gc");
        }
        if (names.contains("gencon")) {
            return standardizeGcName("gencon");
        }
        if (names.contains("optthruput") || names.contains("thruput")) {
            return standardizeGcName("optthruput");
        }
        // HotSpot 非分代：ZGC / Shenandoah（Bean 名不带分代字样）
        if (names.contains("zgc")) {
            return standardizeGcName("zgc");
        }
        if (names.contains("shenandoah")) {
            return standardizeGcName("shenandoah");
        }
        // HotSpot 分代：G1（"G1 Young Generation" / "G1 Old Generation"）
        if (names.contains("g1")) {
            return standardizeGcName("g1 young generation");
        }
        // HotSpot：CMS（ConcurrentMarkSweep 老年代 + ParNew 新生代）——映射表未列，保留既有标准名
        if (names.contains("concurrentmarksweep") || names.contains("cms") || names.contains("parnew")) {
            return "CMS";
        }
        // HotSpot Parallel：PS Scavenge + PS MarkSweep（名称不含 "parallel" 字样，须按 PS 前缀匹配）
        if (names.contains("ps scavenge") || names.contains("ps marksweep") || names.contains("parallel")) {
            return standardizeGcName("parallel scavenge");
        }
        // HotSpot Serial：Copy + MarkSweep——映射表未列，保留既有标准名
        if (names.contains("copy") && names.contains("marksweep")) {
            return "Serial GC";
        }
        // OpenJ9 gencon 双 Bean 形态：Scavenge + Compact（均无 Young/Old 关键字）
        if (names.contains("scavenge") && names.contains("compact")) {
            return standardizeGcName("gencon");
        }
        // 红线回落：Memory Pool 含 nursery/scavenge → Gencon
        if (nurseryPool) {
            return standardizeGcName("gencon");
        }
        // OpenJ9 吞吐导向策略（optthruput / optavgpause，Semeru 21 实测 JMX 形态完全同形）：
        // 仅上报单个 "global" collector 且池无 nursery——此前落到兜底输出裸名 "Global"，
        // 易被误读为同族低延迟 balanced（真 balanced 实测报双 Bean "partial gc"+"global garbage
        // collect"，已被上方具名分支标准化为 OpenJ9 Balanced GC）。此处仅消歧展示名；
        // 该策略为 stop-the-world 型，刻意不进入标签白名单（前端 SettingsPanel 的
        // isLowLatencyGc 以 zgc|shenandoah|balanced|metronome 词命中渲染）——勿改名引入这些词。
        if (gcBeans.size() == 1 && names.contains("global")) {
            return "OpenJ9 Global GC";
        }
        // 兜底：取首个非空 Bean 名并标准化，否则 Unknown GC
        for (GcBeanStat bean : gcBeans) {
            String name = bean.name();
            if (name != null && !name.isBlank()) {
                return standardizeGcName(name);
            }
        }
        return "Unknown GC";
    }

    /** 从平台 MXBean 提取 GC Bean 统计与内存池名称后执行识别；JMX 异常一律兜底 Unknown GC。 */
    private static GcClassification classifyFromPlatform() {
        try {
            List<GcBeanStat> gcBeans = new ArrayList<>(4);
            for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
                gcBeans.add(new GcBeanStat(gc.getName(),
                        safeNonNegative(gc.getCollectionCount()),
                        safeNonNegative(gc.getCollectionTime())));
            }
            List<String> poolNames = new ArrayList<>(8);
            for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
                poolNames.add(pool.getName());
            }
            return classifyGc(gcBeans, poolNames);
        } catch (Throwable t) {
            return GcClassification.UNKNOWN;
        }
    }

    private static long safeNonNegative(long value) {
        return Math.max(value, 0L);
    }

    /**
     * 识别当前 JVM 种类（仅系统属性，不依赖 JMX，异常兜底 Unknown JVM）：
     * java.vm.name 含 OpenJ9 → Eclipse OpenJ9（java.vendor/runtime 含 IBM 或 Semeru → IBM Semeru）；
     * 含 HotSpot / OpenJDK / Server VM → OpenJDK；其余回退 java.vendor。
     */
    static String resolveJvmVendor() {
        try {
            String vmName = systemProperty("java.vm.name", "");
            String vendor = systemProperty("java.vendor", "");
            String runtimeName = systemProperty("java.runtime.name", "");
            String vmLower = vmName.toLowerCase(Locale.ROOT);
            if (vmLower.contains("openj9")) {
                String vendorLower = vendor.toLowerCase(Locale.ROOT);
                String runtimeLower = runtimeName.toLowerCase(Locale.ROOT);
                return vendorLower.contains("ibm") || runtimeLower.contains("semeru")
                        ? "IBM Semeru" : "Eclipse OpenJ9";
            }
            if (vmLower.contains("hotspot") || vmLower.contains("openjdk") || vmLower.contains("server vm")) {
                return "OpenJDK";
            }
            return vendor.isBlank() ? "Unknown JVM" : vendor;
        } catch (Throwable t) {
            return "Unknown JVM";
        }
    }

    private static long stackBytesPerThread(RuntimeMXBean runtime) {
        for (String arg : runtime.getInputArguments()) {
            if (arg.startsWith("-Xss")) {
                long parsed = parseMemorySize(arg.substring(4));
                if (parsed > 0L) {
                    return parsed;
                }
            } else if (arg.startsWith(THREAD_STACK_SIZE)) {
                long parsed = parseMemorySize(arg.substring(THREAD_STACK_SIZE.length()) + "k");
                if (parsed > 0L) {
                    return parsed;
                }
            }
        }
        return DEFAULT_STACK_BYTES;
    }

    private static long maxDirectMemoryBytes(RuntimeMXBean runtime) {
        for (String arg : runtime.getInputArguments()) {
            if (arg.startsWith(MAX_DIRECT_MEMORY)) {
                long parsed = parseMemorySize(arg.substring(MAX_DIRECT_MEMORY.length()));
                return parsed > 0L ? parsed : -1L;
            }
        }
        return -1L;
    }

    private static long parseMemorySize(String text) {
        if (text == null) {
            return -1L;
        }
        String value = text.trim().toLowerCase(Locale.ROOT);
        if (value.isEmpty()) {
            return -1L;
        }
        long multiplier = 1L;
        char suffix = value.charAt(value.length() - 1);
        if (suffix == 'k') {
            multiplier = 1024L;
            value = value.substring(0, value.length() - 1);
        } else if (suffix == 'm') {
            multiplier = 1024L * 1024L;
            value = value.substring(0, value.length() - 1);
        } else if (suffix == 'g') {
            multiplier = 1024L * 1024L * 1024L;
            value = value.substring(0, value.length() - 1);
        }
        try {
            long amount = Long.parseLong(value);
            return amount <= 0L ? -1L : amount * multiplier;
        } catch (NumberFormatException e) {
            return -1L;
        }
    }
}