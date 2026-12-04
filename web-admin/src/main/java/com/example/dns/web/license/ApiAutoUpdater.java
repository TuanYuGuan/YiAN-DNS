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

package com.example.dns.web.license;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 上游拦截源自动更新调度器（网关本机侧，需求 B：2026-12-03）。
 *
 * <p>控制台「API 设置 → 上游拦截源」的开关 + 周期（1d/7d/30d/90d/180d）
 * 控制本类：到期时先 {@link ApiLicenseClient#fetchCatalog 同步目录}——目录
 * 版本号刷新后，{@link ApiRuleSourceManager#enable 逐源启用} 只在版本变化时
 * 才真正重拉规则（版本一致复用本地缓存，天然幂等省流量），完成后经管理器
 * onChange 回调热替换过滤引擎。</p>
 *
 * <p><b>持久化</b>：与授权数据同目录（{@code data/license/}）的
 * {@code api-auto-update.tsv} 单行制表符文件
 * {@code enabled<TAB>intervalDays<TAB>lastRunAt}——沿 {@code api-enabled.tsv}
 * 同款简单格式；写入 .tmp + {@code ATOMIC_MOVE}。</p>
 *
 * <p><b>容错</b>：未绑定 API Key / 网络失败仅 WARN 并保留旧规则，不计失败
 * 惩罚（下一周期自然重试，周期本身以“天”为单位）；损坏配置回退默认（关闭、
 * 7 天）。调度线程为守护线程，{@link #close()} 打断退出。</p>
 *
 * <p><b>循环模型</b>：每 60 秒唤醒比对 {@link #isDue}（基于
 * {@code lastRunAt + intervalDays}）；单轮互斥（AtomicBoolean），手动
 * {@link #triggerNow()} 与周期共用同一入口。开启开关即触发一次立即更新。</p>
 */
public final class ApiAutoUpdater implements AutoCloseable {

    /** 允许的自动更新周期（天），与控制台选项一一对应。 */
    public static final Set<Integer> ALLOWED_INTERVALS = Set.of(1, 7, 30, 90, 180);

    /** 唤醒检查间隔（60 秒，远小于最小周期 1 天）。 */
    private static final long WAKE_INTERVAL_MS = 60_000L;

    /** 配置快照。 */
    public record Config(boolean enabled, int intervalDays, String lastRunAt) {

        public static Config defaults() {
            return new Config(false, 7, "");
        }
    }

    private final Path file;
    private final LicenseSettingsStore settings;
    private final ApiLicenseClient client;
    private final ApiRuleSourceManager sources;

    private final AtomicBoolean running = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile Config config = Config.defaults();
    private volatile Thread worker;
    /** 最近一次异步触发（enabled 翻转 / triggerNow）的工作线程，close 时 join。 */
    private volatile Thread asyncWorker;

    /**
     * @param file     策略文件（{@code data/license/api-auto-update.tsv}）
     * @param settings 授权设置（取当前 API Key）
     * @param client   API 客户端（目录同步）
     * @param sources  上游拦截源管理器（逐源复用启用-下载-热替换链路）
     */
    public ApiAutoUpdater(Path file, LicenseSettingsStore settings,
                          ApiLicenseClient client, ApiRuleSourceManager sources) {
        this.file = file.toAbsolutePath().normalize();
        this.settings = settings;
        this.client = client;
        this.sources = sources;
        load();
    }

    /** 启动循环线程（幂等）。 */
    public synchronized void start() {
        if (worker != null || closed.get()) {
            return;
        }
        Thread thread = new Thread(this::loop, "api-auto-updater");
        thread.setDaemon(true);
        worker = thread;
        thread.start();
    }

    private void loop() {
        while (!closed.get()) {
            try {
                Thread.sleep(WAKE_INTERVAL_MS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }
            if (!closed.get()) {
                Config snapshot = config;
                if (snapshot.enabled()
                        && isDue(snapshot.lastRunAt(), snapshot.intervalDays(), Instant.now())) {
                    runOnce();
                }
            }
        }
    }

    /**
     * 执行一轮自动更新（同步、可测试；并发只放行一个）。
     *
     * @return 本轮成功刷新的源数量；跳过（关闭/无 Key/并发）返回 0
     */
    public int runOnce() {
        if (closed.get()) {
            return 0;
        }
        if (!running.compareAndSet(false, true)) {
            return 0;
        }
        try {
            LicenseSettings identity = settings.current();
            String apiKey = identity == null ? "" : identity.apiKey();
            if (apiKey == null || apiKey.isBlank()) {
                System.err.println("[WARN] 上游拦截源自动更新跳过：未绑定 API Key");
                return 0;
            }
            // 1) 目录先行：版本号刷新是 enable 复用/重拉缓存的判据（幂等关键）
            try {
                ApiLicenseClient.ApiResult<List<CatalogSource>> catalog =
                        client.fetchCatalog(apiKey);
                if (catalog.ok() && catalog.value() != null) {
                    sources.refreshCatalog(catalog.value());
                } else {
                    System.err.println("[WARN] 上游拦截源目录同步失败（HTTP "
                            + catalog.status() + "），本轮按本地目录快照刷新");
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return 0;
            } catch (IOException ioFailure) {
                System.err.println("[WARN] 上游拦截源目录同步失败：" + ioFailure.getMessage());
            }
            // 2) 逐已启用源重走 启用-下载-编译-热替换（失败单源隔离，保留旧规则）
            int refreshed = 0;
            int failed = 0;
            for (ApiSourceView view : sources.views()) {
                if (closed.get()) {
                    return refreshed;
                }
                if (!view.enabled()) {
                    continue;
                }
                try {
                    sources.enable(view.id(), apiKey);
                    refreshed++;
                } catch (IllegalArgumentException | IllegalStateException gone) {
                    failed++;
                    System.err.println("[WARN] 上游拦截源 " + view.id()
                            + " 刷新被拒: " + gone.getMessage());
                } catch (IOException downloadFailure) {
                    failed++;
                    System.err.println("[WARN] 上游拦截源 " + view.id()
                            + " 下载失败（保留旧规则）: " + downloadFailure.getMessage());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return refreshed;
                }
            }
            persistNow();
            if (refreshed > 0 || failed > 0) {
                System.out.println("[INFO] 上游拦截源自动更新完成：刷新 " + refreshed
                        + " 个源，失败 " + failed + " 个");
            }
            return refreshed;
        } finally {
            running.set(false);
        }
    }

    /**
     * 到期判定（纯函数）：{@code lastRunAt + intervalDays} 不晚于 now 即到期；
     * 从未运行或时间不可解析保守视为到期。
     *
     * @param lastRunAtIso 上次完成时刻 ISO-8601（可为空串）
     * @param intervalDays 周期天数
     * @param now          判定时刻
     * @return 是否应执行本轮
     */
    public static boolean isDue(String lastRunAtIso, int intervalDays, Instant now) {
        if (lastRunAtIso == null || lastRunAtIso.isBlank()) {
            return true;
        }
        Instant last;
        try {
            last = Instant.parse(lastRunAtIso.trim());
        } catch (RuntimeException unparsable) {
            return true;
        }
        return !last.plus(Duration.ofDays(intervalDays)).isAfter(now);
    }

    /** 当前配置（管理端回显）。 */
    public Config config() {
        return config;
    }

    /**
     * 保存配置：周期必须命中 {@link #ALLOWED_INTERVALS}；从关闭切到开启
     * 立即异步触发一轮（不等下个唤醒点）。
     *
     * @param enabled      开关
     * @param intervalDays 周期天数
     * @throws IllegalArgumentException 周期非法
     * @throws IOException              持久化失败
     */
    public synchronized void update(boolean enabled, int intervalDays) throws IOException {
        if (!ALLOWED_INTERVALS.contains(intervalDays)) {
            throw new IllegalArgumentException("invalid intervalDays: " + intervalDays);
        }
        boolean turnedOn = enabled && !config.enabled();
        Config next = new Config(enabled, intervalDays, config.lastRunAt());
        write(next);
        config = next;
        if (turnedOn) {
            triggerAsync();
        }
    }

    /** 异步触发一轮并登记工作线程（close 时 join，杜绝停机后继续写盘）。 */
    private void triggerAsync() {
        Thread thread = Thread.ofVirtual().name("api-auto-update-now").start(this::runOnceQuietly);
        this.asyncWorker = thread;
    }

    private void runOnceQuietly() {
        try {
            runOnce();
            Config snapshot = config;
            config = new Config(snapshot.enabled(), snapshot.intervalDays(),
                    Instant.now().toString());
        } catch (RuntimeException e) {
            System.err.println("[WARN] 立即同步上游拦截源异常: " + e.getMessage());
        }
    }

    /** 手动触发一轮（异步），管理端“立即更新”用；未绑定 Key 静默跳过。 */
    public void triggerNow() {
        triggerAsync();
    }

    // ---------- 持久化 ----------

    private void load() {
        try {
            if (!Files.isRegularFile(file)) {
                config = Config.defaults();
                return;
            }
            String line = Files.readString(file, StandardCharsets.UTF_8).lines()
                    .findFirst().orElse("");
            String[] parts = line.split("\t", -1);
            boolean enabled = parts.length > 0 && "true".equals(parts[0].trim());
            int days = 7;
            if (parts.length > 1) {
                try {
                    int parsed = Integer.parseInt(parts[1].trim());
                    if (ALLOWED_INTERVALS.contains(parsed)) {
                        days = parsed;
                    }
                } catch (NumberFormatException ignored) {
                    // 回退默认周期
                }
            }
            String lastRun = parts.length > 2 ? parts[2].trim() : "";
            config = new Config(enabled, days, lastRun);
        } catch (IOException | RuntimeException damaged) {
            config = Config.defaults();
        }
    }

    /** 本轮完成后回写 lastRunAt（保留开关与周期）。 */
    private void persistNow() {
        Config snapshot = config;
        Config next = new Config(snapshot.enabled(), snapshot.intervalDays(),
                Instant.now().toString());
        try {
            write(next);
            config = next;
        } catch (IOException e) {
            System.err.println("[WARN] 上游拦截源自动更新状态落盘失败: " + e.getMessage());
        }
    }

    private void write(Config value) throws IOException {
        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        // 整行显式拼接：enabled<TAB>intervalDays<TAB>lastRunAt（三元加括号防优先级陷阱）
        Files.writeString(tmp, (value.enabled() ? "true" : "false")
                + "\t" + value.intervalDays() + "\t" + value.lastRunAt() + "\n",
                StandardCharsets.UTF_8);
        try {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException fallback) {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    @Override
    public synchronized void close() {
        closed.set(true);
        Thread thread = worker;
        worker = null;
        if (thread != null) {
            thread.interrupt();
        }
        // 在途异步轮次必须收尾（runOnce 头部 closed 检查 + 此处 join）：
        // 停机/测试窗口内不得再有目录与策略文件写入。
        Thread pending = asyncWorker;
        asyncWorker = null;
        if (pending != null && pending != Thread.currentThread()) {
            try {
                pending.join(5_000L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

}