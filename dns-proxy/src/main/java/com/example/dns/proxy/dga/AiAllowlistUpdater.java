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

package com.example.dns.proxy.dga;

import com.example.dns.metrics.MetricsRegistry;
import com.example.dns.storage.AuditLogService;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * AI 拦截白名单拉取器（客户端侧，无版本热更）。
 *
 * <p>云端 {@code GET /api/v1/ai/allowlist}（Bearer + ETag/304）返回降噪
 * 后缀/域名整表文本；本类把它编译为<b>不可变后缀集合</b>（{@code volatile}
 * 引用原子发布），供 {@link AiDgaFilterHandler} 在推理前做命中豁免
 * （命中 → 跳过 AI 判定与上报，解析走向不受影响）。</p>
 *
 * <p><b>匹配语义</b>（与控制台编辑口径一致）：</p>
 * <ul>
 *   <li>{@code aliyuncs.com} —— 裸域及其全部子域（标签边界）；</li>
 *   <li>{@code *.cdn.example.com} 与 {@code .example.com} —— 等价前缀形态，
 *       归一为后缀键；</li>
 *   <li>大小写不敏感、忽略末尾点；空行与 {@code #} 注释跳过。</li>
 * </ul>
 *
 * <p><b>匹配性能</b>：查询域名按标签逐后缀做 {@code HashSet} 命中
 * （每查询 ≤ 标签数个短字符串哈希，100k 条目零线性扫描），
 * 与 DGA 特征提取同为无锁只读，热路径不持锁。</p>
 *
 * <p><b>容错口径</b>（与 {@link AiModelUpdater} 同哲学）：连续失败 ≥3 次
 * 暂停 12 小时；{@code 304} 视为成功；{@code 404}（云端尚未保存过）视为
 * 空表；<b>本地缓存文件为离线保底</b>——启动即回读 {@code data/ai/ai-allowlist.txt}，
 * 网络故障保留上一份生效集合，绝不清空。响应体硬上限 10MB（与控制台保存
 * 上限一致），超限丢弃保留旧集合。</p>
 *
 * <p><b>线程安全</b>：{@link #check()} 由 {@link AtomicBoolean} 互斥；
 * 集合经 {@code volatile} 引用发布，读侧无锁。</p>
 */
public final class AiAllowlistUpdater implements AutoCloseable {

    private static final String ALLOWLIST_PATH = "/api/v1/ai/allowlist";
    private static final String LOCAL_ALLOWLIST_FILE = "ai-allowlist.txt";

    /** 响应体字节上限（与控制台保存 10MB 口径一致）。 */
    private static final int MAX_BODY_BYTES = 10 * 1024 * 1024;
    /** 条目上限（超出保留截断集合并 WARN，云端本应拒绝，防御式兜底）。 */
    private static final int MAX_ENTRIES = 100_000;
    private static final int MAX_CONSECUTIVE_FAILURES = 3;
    private static final long PAUSE_MILLIS = 12L * 3_600_000L;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final String USER_AGENT = "YiANDNS-AiAllowlistUpdater/1.0";

    private final Supplier<String> apiKeySupplier;
    private final String baseUrl;
    private final Path aiDir;
    private final AuditLogService auditLog;
    private final MetricsRegistry metrics;
    private final int checkIntervalHours;
    private final HttpClient http;

    private final AtomicBoolean checking = new AtomicBoolean();
    private final AtomicInteger consecutiveFailures = new AtomicInteger();
    private volatile long pausedUntilMs = 0L;
    private volatile Set<String> suffixes = Set.of();
    private volatile String etag = "";
    private volatile String lastSyncAt = "";
    private volatile ScheduledExecutorService scheduler;

    /**
     * @param apiKeySupplier     API Key 来源（社区版无 Key：静默不拉取）
     * @param baseUrl            API-Server 基址（与模型更新器同源）
     * @param aiDir              本地缓存目录（{@code data/ai}）
     * @param auditLog           审计日志（可 null）
     * @param metrics            指标注册表（可 null）
     * @param checkIntervalHours 检查间隔小时数（&lt;=0 回退 24）
     */
    public AiAllowlistUpdater(Supplier<String> apiKeySupplier, String baseUrl, Path aiDir,
                              AuditLogService auditLog, MetricsRegistry metrics,
                              int checkIntervalHours) {
        this.apiKeySupplier = apiKeySupplier;
        this.baseUrl = normalizeBase(baseUrl);
        this.aiDir = aiDir.toAbsolutePath().normalize();
        this.auditLog = auditLog;
        this.metrics = metrics;
        this.checkIntervalHours = checkIntervalHours > 0 ? checkIntervalHours : 24;
        this.http = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * 启动调度：先回读本地缓存（离线即有表），再异步拉一次并进入周期。
     * 幂等：重复调用无副作用。
     */
    public synchronized void start() {
        loadLocalCache();
        if (scheduler != null) {
            return;
        }
        ScheduledExecutorService next = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "ai-allowlist-updater");
            thread.setDaemon(true);
            return thread;
        });
        scheduler = next;
        next.scheduleWithFixedDelay(this::checkSafely, 0L, checkIntervalHours, TimeUnit.HOURS);
    }

    @Override
    public synchronized void close() {
        ScheduledExecutorService current = scheduler;
        if (current != null) {
            current.shutdownNow();
            scheduler = null;
        }
    }

    private void checkSafely() {
        try {
            check();
        } catch (RuntimeException e) {
            System.err.println("[WARN] AI 白名单检查异常（不影响服务）: " + e.getMessage());
        }
    }

    /**
     * 执行一次拉取（同步、可测试）。并发触发只放行一个。
     *
     * @return true = 集合无变化或成功更新；false = 本轮失败（保留旧集合）
     */
    public boolean check() {
        long now = System.currentTimeMillis();
        if (now < pausedUntilMs) {
            return false;
        }
        String apiKey = apiKeySupplier == null ? null : apiKeySupplier.get();
        if (apiKey == null || apiKey.isBlank()) {
            return false; // 未绑定 Key：无从拉取（不构成失败计数）
        }
        if (!checking.compareAndSet(false, true)) {
            return false;
        }
        try {
            return doCheck(apiKey);

        } catch (RuntimeException e) {
            recordFailure("白名单检查异常: " + e.getMessage());
            return false;
        } finally {
            checking.set(false);
        }
    }

    private boolean doCheck(String apiKey) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + ALLOWLIST_PATH))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "text/plain")
                .header("User-Agent", USER_AGENT)
                .header("Authorization", "Bearer " + apiKey)
                .GET();
        if (!etag.isEmpty()) {
            builder.header("If-None-Match", etag);
        }
        String body; // null=失败，""=空表
        try {
            HttpResponse<InputStream> response =
                    http.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
            int status = response.statusCode();
            try (InputStream in = response.body()) {
                if (status == 304) {
                    consecutiveFailures.set(0);
                    metricsIncrement("ai.allowlist.update.success");
                    return true;
                }
                if (status == 200) {
                    byte[] raw = in.readNBytes(MAX_BODY_BYTES + 1);
                    if (raw.length > MAX_BODY_BYTES) {
                        recordFailure("白名单响应超过 10MB 上限，丢弃保留旧表");
                        return false;
                    }
                    body = new String(raw, StandardCharsets.UTF_8);
                    String newEtag = response.headers().firstValue("ETag").orElse("");
                    if (!newEtag.isEmpty()) {
                        etag = newEtag;
                    }
                } else if (status == 404) {
                    // 云端尚未保存过白名单：视为空表（合法态，不算失败）
                    body = "";
                    etag = "";
                } else {
                    recordFailure("白名单拉取 HTTP " + status);
                    return false;
                }
            }
        } catch (IOException e) {
            recordFailure("白名单拉取失败: " + e.getMessage());
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        Set<String> parsed = parse(body);
        suffixes = parsed;
        persistCache(body);
        lastSyncAt = Instant.now().toString();
        consecutiveFailures.set(0);
        metricsIncrement("ai.allowlist.update.success");
        audit("AI_ALLOWLIST_UPDATE", "", "entries=" + parsed.size());
        System.out.println("[INFO] AI 白名单已同步：" + parsed.size() + " 条（ETag 协商热更新）");
        return true;
    }

    /**
     * 域名命中判定（热路径无锁读）：按标签逐后缀查不可变集合，
     * 首个命中即返回——裸域条目同时覆盖其全部子域（标签边界）。
     *
     * @param domain 查询域名（任意大小写，可带尾点）
     * @return 命中白名单返回 true
     */
    public boolean matches(String domain) {
        Set<String> snapshot = suffixes; // volatile 读一次，快照内判定
        if (snapshot.isEmpty() || domain == null || domain.isEmpty()) {
            return false;
        }
        String normalized = domain;
        if (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        normalized = normalized.toLowerCase(Locale.ROOT);
        int from = 0;
        while (from < normalized.length()) {
            if (snapshot.contains(normalized.substring(from))) {
                return true;
            }
            int dot = normalized.indexOf('.', from);
            if (dot < 0) {
                break;
            }
            from = dot + 1;
        }
        return false;
    }

    /** 当前生效条目数（管理端“白名单条目数”展示源）。 */
    public int entryCount() {
        return suffixes.size();
    }

    /** 最近一次成功同步时刻（ISO-8601；从未同步为空串）。 */
    public String lastSyncAt() {
        return lastSyncAt;
    }

    /** 启动回读本地缓存（离线保底；损坏回退空表）。 */
    private void loadLocalCache() {
        Path file = aiDir.resolve(LOCAL_ALLOWLIST_FILE);
        if (!Files.isRegularFile(file)) {
            return;
        }
        try {
            byte[] raw = Files.readAllBytes(file);
            if (raw.length > MAX_BODY_BYTES) {
                return;
            }
            suffixes = parse(new String(raw, StandardCharsets.UTF_8));
            System.out.println("[INFO] AI 白名单本地缓存已载入：" + suffixes.size() + " 条");
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] AI 白名单本地缓存读取失败，按空表处理: " + e.getMessage());
        }
    }

    /**
     * 文本 → 后缀键集合（归一化：小写、去尾点、剥离 {@code *.} / {@code .} 前缀；
     * 空行与 {@code #} 注释跳过；形态可疑行跳过并计数告警，不整体拒收）。
     */
    private static Set<String> parse(String text) {
        Set<String> set = new HashSet<>();
        if (text == null || text.isBlank()) {
            return Set.copyOf(set);
        }
        int skipped = 0;
        for (String line : text.split("\r\n|\n|\r")) {
            String entry = line.trim().toLowerCase(Locale.ROOT);
            if (entry.isEmpty() || entry.startsWith("#")) {
                continue;
            }
            if (entry.startsWith("*.")) {
                entry = entry.substring(2);
            } else if (entry.startsWith(".")) {
                entry = entry.substring(1);
            }
            if (entry.endsWith(".")) {
                entry = entry.substring(0, entry.length() - 1);
            }
            if (entry.isEmpty() || entry.length() > 253
                    || !entry.matches("[a-z0-9._-]+")) {
                skipped++;
                continue;
            }
            if (set.size() >= MAX_ENTRIES) {
                System.err.println("[WARN] AI 白名单超过 " + MAX_ENTRIES
                        + " 条截断加载（云端应已拒绝，请检查列表）");
                break;
            }
            set.add(entry);
        }
        if (skipped > 0) {
            System.err.println("[WARN] AI 白名单跳过 " + skipped + " 行可疑条目");
        }
        return Set.copyOf(set);
    }

    private void persistCache(String body) {
        try {
            Files.createDirectories(aiDir);
            Path tmp = aiDir.resolve(LOCAL_ALLOWLIST_FILE + ".tmp");
            Files.writeString(tmp, body == null ? "" : body, StandardCharsets.UTF_8);
            Path target = aiDir.resolve(LOCAL_ALLOWLIST_FILE);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException fallback) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            // 缓存落盘失败不影响本批内存集合生效，下次拉取继续覆盖
            System.err.println("[WARN] AI 白名单缓存落盘失败: " + e.getMessage());
        }
    }

    private void recordFailure(String message) {
        int failures = consecutiveFailures.incrementAndGet();
        metricsIncrement("ai.allowlist.update.failed");
        System.err.println("[WARN] AI 白名单更新失败（保留旧表）: " + message);
        if (failures >= MAX_CONSECUTIVE_FAILURES) {
            pausedUntilMs = System.currentTimeMillis() + PAUSE_MILLIS;
            consecutiveFailures.set(0);
            System.err.println("[WARN] AI 白名单连续更新失败 " + MAX_CONSECUTIVE_FAILURES
                    + " 次，暂停检查 12 小时");
        }
    }

    private void metricsIncrement(String name) {
        if (metrics == null) {
            return;
        }
        try {
            metrics.incrementCounter(name);
        } catch (RuntimeException ignored) {
            // 指标链路故障不反噬白名单主链路
        }
    }

    private void audit(String action, String target, String details) {
        if (auditLog == null) {
            return;
        }
        try {
            auditLog.record("system", "", action, target, details);
        } catch (RuntimeException ignored) {
            // 审计链路故障不反噬主链路
        }
    }

    private static String normalizeBase(String value) {
        String base = value == null || value.isBlank()
                ? AiModelUpdater.DEFAULT_BASE_URL : value.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }
}