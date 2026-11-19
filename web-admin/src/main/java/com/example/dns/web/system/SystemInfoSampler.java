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
import java.lang.management.MemoryUsage;
import java.lang.management.OperatingSystemMXBean;
import java.lang.management.RuntimeMXBean;
import java.lang.management.ThreadMXBean;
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

        long youngCount = 0L;
        long oldCount = 0L;
        long youngTimeMs = 0L;
        long oldTimeMs = 0L;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            long count = Math.max(gc.getCollectionCount(), 0L);
            long timeMs = Math.max(gc.getCollectionTime(), 0L);
            if (isYoungCollector(gc.getName())) {
                youngCount += count;
                youngTimeMs += timeMs;
            } else {
                oldCount += count;
                oldTimeMs += timeMs;
            }
        }
        long totalGcTimeMs = youngTimeMs + oldTimeMs;
        long recentPauseMs = lastTotalGcTimeMs < 0L ? 0L : Math.max(0L, totalGcTimeMs - lastTotalGcTimeMs);
        lastTotalGcTimeMs = totalGcTimeMs;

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
                youngCount,
                oldCount,
                youngTimeMs,
                oldTimeMs,
                recentPauseMs,
                totalGcTimeMs,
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