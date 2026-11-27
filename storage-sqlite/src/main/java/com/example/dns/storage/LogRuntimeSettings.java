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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 日志运行时设置：错误日志等级阈值与慢日志耗时阈值。
 *
 * <p><b>为什么不用 Logback/重新加载配置：</b>阈值需要在 DNS 热路径上做一次
 * 极轻量的判断，本类用 {@link AtomicReference} 缓存当前值，写入日志前只做一次
 * {@link LogLevel#atLeast(LogLevel)} / {@code elapsed < threshold} 比较，
 * 不触碰配置树、不触发监听器、不重启任何组件。</p>
 *
 * <p>持久化：与 SQLite 库同目录的 {@code log-settings.properties}（JDK 原生
 * {@link Properties}，不引入新依赖）。启动时读取，修改时原子落盘；落盘失败
 * 则不修改内存值，保证「页面显示 = 实际生效」。</p>
 */
public final class LogRuntimeSettings {

    /** 默认错误日志阈值：WARN（三档全部记录）。 */
    public static final LogLevel DEFAULT_ERROR_THRESHOLD = LogLevel.WARN;
    /** 默认慢日志阈值：500ms。 */
    public static final long DEFAULT_SLOW_THRESHOLD_MS = 500L;
    /** 慢日志阈值下限（毫秒）。 */
    public static final long MIN_SLOW_THRESHOLD_MS = 1L;
    /** 慢日志阈值上限（毫秒）：10 分钟，防止误填导致队列被灌满。 */
    public static final long MAX_SLOW_THRESHOLD_MS = 600_000L;

    private static final String KEY_ERROR_THRESHOLD = "errorLogThreshold";
    private static final String KEY_SLOW_THRESHOLD_MS = "slowLogThresholdMs";

    private final Path file;
    private final AtomicReference<LogLevel> errorThreshold =
            new AtomicReference<>(DEFAULT_ERROR_THRESHOLD);
    private final AtomicReference<Long> slowThresholdMs =
            new AtomicReference<>(DEFAULT_SLOW_THRESHOLD_MS);

    /**
     * 从属性文件加载设置；文件不存在或读取失败时使用默认值（仅告警，不阻断启动）。
     *
     * @param file 属性文件路径（通常与 yiandns.db 同目录）
     */
    public LogRuntimeSettings(Path file) {
        this.file = file;
        load();
    }

    /** 当前错误日志阈值（热路径直接读取该 AtomicReference）。 */
    public LogLevel errorThreshold() {
        return errorThreshold.get();
    }

    /** 当前慢日志阈值（毫秒）。 */
    public long slowThresholdMs() {
        return slowThresholdMs.get();
    }

    /**
     * 错误等级是否达到写入阈值。
     *
     * @param level 本次日志等级
     * @return true 表示应写入 error_logs
     */
    public boolean isErrorLevelEnabled(LogLevel level) {
        return level != null && level.atLeast(errorThreshold.get());
    }

    /**
     * 更新阈值并原子落盘；任一参数为 null 时保留当前值。
     *
     * @param level         新的错误等级阈值
     * @param thresholdMs   新的慢日志阈值（毫秒），超出 [1, 600000] 自动收敛
     * @throws IOException 属性文件写入失败（此时内存值不变）
     */
    public synchronized void update(LogLevel level, Long thresholdMs) throws IOException {
        LogLevel nextLevel = level == null ? errorThreshold.get() : level;
        long nextMs = thresholdMs == null
                ? slowThresholdMs.get()
                : clampSlowThreshold(thresholdMs);
        save(nextLevel, nextMs);
        errorThreshold.set(nextLevel);
        slowThresholdMs.set(nextMs);
    }

    /** 慢阈值收敛到合法区间。 */
    public static long clampSlowThreshold(long value) {
        return Math.max(MIN_SLOW_THRESHOLD_MS, Math.min(MAX_SLOW_THRESHOLD_MS, value));
    }

    private void load() {
        if (file == null || !Files.isRegularFile(file)) {
            return;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            properties.load(in);
        } catch (IOException e) {
            System.err.println("[WARN] 日志运行时设置读取失败，使用默认值: " + e.getMessage());
            return;
        }
        LogLevel parsed = LogLevel.parse(properties.getProperty(KEY_ERROR_THRESHOLD));
        if (parsed != null) {
            errorThreshold.set(parsed);
        }
        String ms = properties.getProperty(KEY_SLOW_THRESHOLD_MS);
        if (ms != null) {
            try {
                slowThresholdMs.set(clampSlowThreshold(Long.parseLong(ms.trim())));
            } catch (NumberFormatException e) {
                System.err.println("[WARN] 慢日志阈值格式非法，使用默认 "
                        + DEFAULT_SLOW_THRESHOLD_MS + "ms: " + ms);
            }
        }
    }

    private void save(LogLevel level, long thresholdMs) throws IOException {
        if (file == null) {
            return;
        }
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Properties properties = new Properties();
        properties.setProperty(KEY_ERROR_THRESHOLD, level.name());
        properties.setProperty(KEY_SLOW_THRESHOLD_MS, Long.toString(thresholdMs));
        Path temp = file.resolveSibling(file.getFileName() + ".tmp");
        try (OutputStream out = Files.newOutputStream(temp)) {
            properties.store(out, "YiANDNS log runtime settings");
        }
        try {
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** 属性文件路径（测试/诊断）。 */
    public Path file() {
        return file;
    }
}