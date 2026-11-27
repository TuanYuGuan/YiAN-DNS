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

package com.example.dns.proxy;

import com.example.dns.config.ConfigValidationException;
import com.example.dns.config.DnsConfig;
import com.example.dns.config.DnsConfigManager;
import com.example.dns.filter.FilterEngine;
import com.example.dns.filter.ReloadableFilterEngine;
import com.example.dns.storage.RuntimeLogService;
import com.example.dns.web.RuleService;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * 过滤引擎热重建协调器：
 * <ul>
 *   <li>轮询配置文件与本地规则文件 mtime；规则文件变更只重建引擎，不重启服务；</li>
 *   <li>配置文件变更先 {@link DnsConfigManager#reload()}，再重建引擎；</li>
 *   <li>单线程旁路构建 + {@link ReloadableFilterEngine#swap} 原子替换；</li>
 *   <li>多次变更合并为一次重建，查询线程始终读取旧引擎，不阻塞 DNS 查询。</li>
 * </ul>
 */
public final class FilterReloadCoordinator implements AutoCloseable {

    private static final long POLL_INTERVAL_SECONDS = 2;

    private final DnsConfigManager configManager;
    private final List<Path> configFiles;
    private final RuleService ruleService;
    private final ReloadableFilterEngine engine;
    private final Function<DnsConfig, FilterEngine> engineFactory;
    private final Map<Path, Long> lastModified = new ConcurrentHashMap<>();
    private final ScheduledExecutorService poller;
    private final ExecutorService rebuilder;
    private final AtomicBoolean pending = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();
    /** 运行日志入口（可选）：热更新成功/失败写入 runtime_logs，异步落盘。 */
    private volatile RuntimeLogService runtimeLog;

    public FilterReloadCoordinator(DnsConfigManager configManager,
                                   List<Path> configFiles,
                                   RuleService ruleService,
                                   ReloadableFilterEngine engine,
                                   Function<DnsConfig, FilterEngine> engineFactory) {
        this.configManager = configManager;
        this.configFiles = configFiles == null ? List.of() : List.copyOf(configFiles);
        this.ruleService = ruleService;
        this.engine = engine;
        this.engineFactory = engineFactory;
        this.poller = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "filter-file-watch");
            thread.setDaemon(true);
            return thread;
        });
        this.rebuilder = Executors.newSingleThreadExecutor(
                Thread.ofVirtual().name("filter-rebuild-", 0).factory());
    }

    /**
     * 注入运行日志服务（SQLite 启用时由网关调用）；null 表示不记录运行轨迹。
     *
     * @param service 运行日志服务
     */
    public void setRuntimeLog(RuntimeLogService service) {
        this.runtimeLog = service;
    }

    public void start() {
        for (Path file : allWatchPaths()) {
            lastModified.put(file, modified(file));
        }
        poller.scheduleWithFixedDelay(this::tick, POLL_INTERVAL_SECONDS,
                POLL_INTERVAL_SECONDS, TimeUnit.SECONDS);
    }

    /** 由 RuleService（Web/远程下载）或配置监听器调用；多次调用会合并。 */
    public void requestRebuild(String reason) {
        if (closed.get()) {
            return;
        }
        if (pending.compareAndSet(false, true)) {
            rebuilder.execute(this::drainRebuild);
        }
    }

    private void drainRebuild() {
        do {
            pending.set(false);
            try {
                FilterEngine next = engineFactory.apply(configManager.current());
                engine.swap(next);
                System.out.println("[HOT] 过滤引擎已原子重建并生效");
                RuntimeLogService log = runtimeLog;
                if (log != null) {
                    log.info("FILTER_REBUILD_OK", "过滤引擎已原子重建并生效");
                }
            } catch (RuntimeException e) {
                System.err.println("[WARN] 过滤引擎热重建失败，保持旧规则: " + e.getMessage());
                RuntimeLogService log = runtimeLog;
                if (log != null) {
                    log.warn("FILTER_REBUILD_FAILED",
                            "过滤引擎热重建失败，保持旧规则: " + e.getMessage());
                }
            }
        } while (pending.get() && !closed.get());
    }

    private void tick() {
        if (closed.get()) {
            return;
        }
        boolean changed = false;
        boolean configChanged = false;
        for (Path file : configFiles) {
            if (file == null || !Files.isRegularFile(file)) {
                continue;
            }
            long current = modified(file);
            Long previous = lastModified.put(file, current);
            if (previous != null && previous != current) {
                configChanged = true;
            }
        }
        if (configChanged) {
            try {
                configManager.reload();
                changed = true;
            } catch (IOException | ConfigValidationException e) {
                System.err.println("[WARN] 配置文件变更但重新加载失败，保留旧配置: "
                        + e.getMessage());
            }
        }
        for (Path file : ruleFiles()) {
            if (!Files.isRegularFile(file)) {
                continue;
            }
            long current = modified(file);
            Long previous = lastModified.put(file, current);
            if (previous != null && previous != current) {
                changed = true;
            } else if (previous == null) {
                changed = true;
            }
        }
        if (changed) {
            requestRebuild("file-changed");
        }
    }

    private List<Path> allWatchPaths() {
        Set<Path> paths = new LinkedHashSet<>(configFiles);
        paths.addAll(ruleFiles());
        return List.copyOf(paths);
    }

    private List<Path> ruleFiles() {
        DnsConfig config = configManager.current();
        DnsConfig.FilterConfig filter = config.filter();
        List<Path> paths = new ArrayList<>();
        for (String path : filter.blocklistPaths()) {
            addPath(paths, path);
        }
        for (String path : filter.allowlistPaths()) {
            addPath(paths, path);
        }
        for (String path : filter.rewritePaths()) {
            addPath(paths, path);
        }
        for (DnsConfig.ClientRules client : filter.clients()) {
            for (String path : client.blocklistPaths()) {
                addPath(paths, path);
            }
            for (String path : client.allowlistPaths()) {
                addPath(paths, path);
            }
        }
        paths.add(ruleService.rulesFile());
        return List.copyOf(paths);
    }

    private static void addPath(List<Path> paths, String raw) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            paths.add(Path.of(raw));
        } catch (RuntimeException ignored) {
            // 非法路径由加载阶段告警，监听器忽略
        }
    }

    private static long modified(Path file) {
        try {
            return Files.getLastModifiedTime(file).toMillis();
        } catch (IOException e) {
            return -1L;
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        poller.shutdownNow();
        rebuilder.shutdownNow();
    }
}