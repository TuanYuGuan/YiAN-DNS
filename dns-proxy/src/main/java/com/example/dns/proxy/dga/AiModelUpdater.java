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
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * AI 模型动态下发与热更新器（客户端侧，{@code dns-proxy}）。
 *
 * <p><b>核心流程</b>：启动时异步检查一次 → 之后每 {@code checkIntervalHours}（默认 24h）检查：</p>
 * <ol>
 *   <li>{@code GET /api/v1/ai/model/latest}（Bearer API Key）取云端版本；</li>
 *   <li><b>SemVer 数值比较</b>：仅当云端版本严格大于本地才更新（{@link SemanticVersion}）；</li>
 *   <li>{@link AtomicBoolean} 互斥，杜绝多线程/多触发并发下载；</li>
 *   <li>虚拟线程（调度线程）下载至 {@code .tmp}，校验 {@code sha256} 与 {@code sizeBytes}，
 *       任一不符立即丢弃；</li>
 *   <li>{@code Files.move(..., ATOMIC_MOVE)} 原子替换正式文件；</li>
 *   <li>解析新模型失败（JSON 格式错/维度不匹配）→ 捕获异常、保留旧引擎、打印
 *       {@code [ERROR] AI 模型热更新失败，已保留旧版}；</li>
 *   <li>{@link AtomicReference#set} 热替换 {@link CnnInferenceEngine} 内存实例（查询热路径只读，无锁零等待）。</li>
 * </ol>
 *
 * <p><b>失败/离线容错</b>：连续失败 &gt;= 3 次暂停检查 12 小时（防刷日志）；启动时若本地
 * {@code data/ai/} 缓存缺失且网络不可用，由装配方回退 classpath 默认模型（打印
 * {@code [WARN] 使用默认模型}）。</p>
 *
 * <p><b>可观测性</b>：成功/失败写审计日志（{@link AuditLogService}）并累加
 * {@code ai.model.update.success / ai.model.update.failed} 指标（{@link MetricsRegistry}）。</p>
 *
 * <p><b>线程安全</b>：{@link #check()} 由 {@link AtomicBoolean} 串行；引擎引用通过
 * {@link AtomicReference} 原子发布。</p>
 */
public final class AiModelUpdater implements AutoCloseable {

    /** 官方 API-Server 基址（不含 {@code /api}；可用 -Dyiandns.aiModel.updateUrl 覆盖）。 */
    public static final String DEFAULT_BASE_URL = "https://api.yiancloud.com.cn";

    private static final String LATEST_PATH = "/api/v1/ai/model/latest";
    private static final String VERSIONS_PATH = "/api/v1/ai/model/versions";
    private static final String DOWNLOAD_PATH = "/api/v1/ai/model/download/";
    private static final String LOCAL_MODEL_FILE = "dga_cnn_model.json";
    private static final String LOCAL_META_FILE = "model_meta.txt";
    private static final String LOCAL_VERSION_FILE = "ai-model-meta.json";

    /** 单文件下载上限（50MB），与服务端一致，防超大文件打爆客户端。 */
    private static final long MAX_MODEL_BYTES = 50L * 1024 * 1024;
    private static final int MAX_CONSECUTIVE_FAILURES = 3;
    private static final long PAUSE_MILLIS = 12L * 3_600_000L;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final String USER_AGENT = "YiANDNS-AiModelUpdater/1.0";

    private final AtomicReference<CnnInferenceEngine> engineRef;
    private final Supplier<String> apiKeySupplier;
    private final String baseUrl;
    private final Path aiDir;
    private final AuditLogService auditLog;
    private final MetricsRegistry metrics;
    private final int checkIntervalHours;
    private final HttpClient http;

    private final AtomicBoolean updating = new AtomicBoolean();
    private final AtomicInteger consecutiveFailures = new AtomicInteger();
    private volatile long pausedUntilMs = 0L;
    private volatile String localVersion;
    /** 本地已加载模型的完整元数据（含 accuracy/trainSamples/releaseDate；无则 null）。 */
    private volatile AiModelMeta localMeta;
    /** 特征库版本偏好：{@code auto}=跟随云端最新；否则应用指定版本。 */
    private volatile String pinnedVersion = PINNED_AUTO;
    private volatile ScheduledExecutorService scheduler;

    /**
     * @param engineRef         共享引擎引用（与 {@link AiDgaFilterHandler} 共用同一实例，热替换即对其 {@code set}）
     * @param apiKeySupplier    API Key 来源（如 {@code () -> licenseSettings.current().apiKey()}）
     * @param baseUrl           API-Server 基址（如 {@code https://api.yiancloud.com.cn}）
     * @param aiDir            本地缓存目录（{@code data/ai}）
     * @param auditLog          审计日志服务（可为 null）
     * @param metrics           指标注册表（可为 null）
     * @param checkIntervalHours 检查间隔小时数（&lt;=0 回退 24）
     */
    public AiModelUpdater(AtomicReference<CnnInferenceEngine> engineRef,
                          Supplier<String> apiKeySupplier,
                          String baseUrl,
                          Path aiDir,
                          AuditLogService auditLog,
                          MetricsRegistry metrics,
                          int checkIntervalHours) {
        // 引用本身必须存在；初始引擎允许为 null（v1.1.5-Beta2 纯云端下发：
        // 无内置/无缓存时先挂载空引擎，本更新器命中后 engineRef.set 即刻生效）
        if (engineRef == null) {
            throw new IllegalArgumentException("engineRef is required");
        }
        this.engineRef = engineRef;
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
        this.localMeta = readLocalMeta();
        this.localVersion = localMeta == null ? null : localMeta.version();
    }

    /** 当前已加载版本（无则为 null）。 */
    public String localVersion() {
        return localVersion;
    }

    /** 当前已加载模型的完整元数据（未加载/旧缓存无指标字段时为 null）。 */
    public AiModelMeta localMeta() {
        return localMeta;
    }

    /**
     * 启动调度：异步执行一次，之后每 {@code checkIntervalHours} 小时执行。
     * 幂等：重复调用无副作用。
     */
    public synchronized void start() {
        if (scheduler != null) {
            return;
        }
        ScheduledExecutorService next = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "ai-model-updater");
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
            System.err.println("[WARN] AI 模型检查异常（不影响服务）: " + e.getMessage());
        }
    }

    /** “跟随云端最新发布”的版本偏好值（{@code filter.aiModelVersion} 默认）。 */
    public static final String PINNED_AUTO = "auto";

    /**
     * 设置特征库版本偏好（配置热更新与装配入口调用）。
     *
     * @param version {@code auto} 跟随最新；{@code vX.Y.Z} 应用指定版本
     *                （null/空白归一为 auto，非法形态由配置层净化）
     */
    public void setPinnedVersion(String version) {
        this.pinnedVersion = version == null || version.isBlank()
                ? PINNED_AUTO : version.trim();
    }

    /** 当前版本偏好（管理端回显）。 */
    public String pinnedVersion() {
        return pinnedVersion;
    }

    /**
     * 异步触发一次检查（管理端“应用版本/立即检查”入口，不阻塞请求线程）。
     */
    public void triggerCheck() {
        Thread.ofVirtual().name("ai-model-trigger").start(this::checkSafely);
    }

    /**
     * 拉取云端全量版本列表原始 JSON（管理端下拉代理源；无 Key/失败返回空表
     * JSON，不抛异常——列表展示绝不反噬页面）。
     */
    public String fetchVersionsJson() {
        String apiKey = apiKeySupplier == null ? null : apiKeySupplier.get();
        String body = fetchVersionsRawJson(apiKey);
        return body == null ? "{\"versions\":[]}" : body;
    }

    /** JSON → 元数据列表；null=网络失败，空表=无数据。 */
    private List<AiModelMeta> checkVersionsResult(String rawJson) {
        if (rawJson == null) {
            return null;
        }
        return AiModelMeta.parseVersionList(rawJson);
    }

    /** 携带指定 Key 的列表 GET；非 200/IO 失败返回 null。 */
    private String fetchVersionsRawJson(String apiKey) {
        if (apiKey == null || apiKey.isBlank()) {
            return null;
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + VERSIONS_PATH))
                    .timeout(REQUEST_TIMEOUT)
                    .header("Accept", "application/json")
                    .header("User-Agent", USER_AGENT)
                    .header("Authorization", "Bearer " + apiKey)
                    .GET()
                    .build();
            HttpResponse<String> response = http.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return response.statusCode() == 200 ? response.body() : null;
        } catch (IOException ioFailure) {
            return null;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    /**
     * 指定版本应用流程：列表元数据 → 命中目标 → 非本地即走与升级完全一致的
     * 下载/校验/解析/原子替换链路（sha256/sizeBytes 校验不因指定版本而放松）。
     */
    private void applyPinned(String apiKey, String pinned) throws InterruptedException {
        List<AiModelMeta> remoteVersions = checkVersionsResult(fetchVersionsRawJson(apiKey));
        if (remoteVersions == null) {
            recordFailure("获取特征库版本列表失败（指定版本 " + pinned + " 待重试）");
            return;
        }
        AiModelMeta target = null;
        for (AiModelMeta meta : remoteVersions) {
            if (pinned.equals(meta.version())) {
                target = meta;
                break;
            }
        }
        if (target == null) {
            System.err.println("[WARN] 云端不存在指定特征库版本 " + pinned
                    + "（检查 filter.aiModelVersion 配置；保留当前引擎）");
            return;
        }
        if (pinned.equals(localVersion)) {
            return; // 已是目标版本
        }
        if (!downloadAndSwap(apiKey, target, false)) {
            recordFailure("应用指定版本失败 version=" + pinned);
            return;
        }
        System.out.println("[INFO] 已按管理端选择应用特征库版本 → " + pinned
                + "（pinned 模式，后续检查持续对齐该版本）");
    }

    /**
     * 执行一次检查（同步、可测试）。并发触发时只有第一个真正执行。
     */
    public void check() {
        long now = System.currentTimeMillis();
        if (now < pausedUntilMs) {
            return;
        }
        String apiKey = apiKeySupplier == null ? null : apiKeySupplier.get();
        if (apiKey == null || apiKey.isBlank()) {
            // 未绑定 API Key（社区版）：无从下载，静默跳过
            return;
        }
        if (!updating.compareAndSet(false, true)) {
            return; // 已有检查在跑：并发防重
        }
        try {
            String pinned = pinnedVersion;
            if (!PINNED_AUTO.equals(pinned)) {
                // 指定版本模式：运维在管理端显式选定版本——按云端版本列表元数据
                // 下载应用（允许降级到任意历史版本，这是显式选择而非静默降级）
                applyPinned(apiKey, pinned);
                return;
            }
            AiModelMeta remote = fetchLatest(apiKey);
            if (remote == null) {
                recordFailure("获取版本信息失败");
                return;
            }
            // 强制回滚通道（需求口径）：云端 forceUpdate=true 且目标版本
            // 严格低于本地 —— 跳过常规 SemVer“严格大于”门槛，直接下载热替换；
            // 其余情形维持既有判定（仅云端更高才更新），forceUpdate 不得成为
            // 任意降级的万能钥匙（目标不低于/等于本地时无需回滚动作）
            boolean rollback = remote.forceUpdate() && isRollbackTarget(remote.version(), localVersion);
            if (!rollback && !isNewer(remote.version(), localVersion)) {
                return; // 云端不高于本地且无强制回滚指令：无更新
            }
            if (!downloadAndSwap(apiKey, remote, rollback)) {
                recordFailure("下载/校验/解析失败 version=" + remote.version());
                return;
            }
            if (rollback) {
                System.err.println("[WARN] 接收到云端强制回滚指令，AI 模型已回退至 "
                        + remote.version());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException e) {
            recordFailure("更新异常: " + e.getMessage());
        } finally {
            updating.set(false);
        }
    }

    // ---------------- 网络 ----------------

    private AiModelMeta fetchLatest(String apiKey) throws InterruptedException {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + LATEST_PATH))
                    .timeout(REQUEST_TIMEOUT)
                    .header("Accept", "application/json")
                    .header("User-Agent", USER_AGENT)
                    .header("Authorization", "Bearer " + apiKey)
                    .GET()
                    .build();
            HttpResponse<String> response = http.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() != 200) {
                return null;
            }
            return AiModelMeta.parse(response.body());
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * 下载、校验、解析并原子热替换。
     *
     * @param rollback 本次是否经强制回滚通道触发（仅审计标注；
     *                 下载/校验/替换链路与正常升级完全一致）
     */
    private boolean downloadAndSwap(String apiKey, AiModelMeta remote, boolean rollback)
            throws InterruptedException {
        Path tmpModel = aiDir.resolve(LOCAL_MODEL_FILE + ".tmp");
        Path tmpMeta = aiDir.resolve(LOCAL_META_FILE + ".tmp");
        try {
            Files.createDirectories(aiDir);
            // 1. 下载模型权重到 .tmp 并校验 sha256/sizeBytes（任一不符立即丢弃）
            download(remote.version(), remote.modelFile(), apiKey, tmpModel,
                    remote.sha256(), remote.sizeBytes());
            // 2. 下载配置文件到 .tmp（无哈希，尺寸上限保护）
            try {
                download(remote.version(), remote.metaFile(), apiKey, tmpMeta, null, -1L);
            } catch (IOException metaFailure) {
                // 配置下载失败不致命：沿用本地已有 meta（若存在）；后续解析可回退
                System.err.println("[WARN] AI 模型配置文件下载失败，沿用本地: "
                        + metaFailure.getMessage());
                deleteQuietly(tmpMeta);
            }
            // 3. 解析新模型（维度不匹配/格式错 → 抛异常）
            Path metaForLoad = Files.isRegularFile(tmpMeta) ? tmpMeta : null;
            CnnModel newModel;
            try {
                newModel = CnnModelLoader.load(tmpModel, metaForLoad);
            } catch (IOException | RuntimeException parseFailure) {
                System.err.println("[ERROR] AI 模型热更新失败，已保留旧版: "
                        + parseFailure.getMessage());
                deleteQuietly(tmpModel);
                deleteQuietly(tmpMeta);
                return false;
            }
            // 4. 原子替换正式文件
            atomicMove(tmpModel, aiDir.resolve(LOCAL_MODEL_FILE));
            if (Files.isRegularFile(tmpMeta)) {
                atomicMove(tmpMeta, aiDir.resolve(LOCAL_META_FILE));
            }
            // 5. 记录本地版本（供下次比对 / 重启恢复）
            writeLocalVersion(remote);
            // 6. 热替换引擎（AtomicReference set，查询热路径下一次读即生效）
            engineRef.set(new CnnInferenceEngine(newModel));
            this.localMeta = remote;
            this.localVersion = remote.version();
            consecutiveFailures.set(0);
            pausedUntilMs = 0L;
            metricsIncrement("ai.model.update.success");
            audit("AI_MODEL_UPDATE_SUCCESS", remote.version(),
                    "bytes=" + remote.sizeBytes() + ",sha256=" + remote.sha256()
                            + (rollback ? ",rollback=true" : ""));
            System.out.println("[INFO] AI 模型热更新成功 → " + remote.version());
            return true;
        } catch (IOException e) {
            deleteQuietly(tmpModel);
            deleteQuietly(tmpMeta);
            System.err.println("[ERROR] AI 模型热更新失败，已保留旧版: " + e.getMessage());
            return false;
        }
    }

    /**
     * 流式下载单个文件到 {@code target}，边写边算 SHA-256，并校验长度/哈希。
     *
     * @param expectedSha  期望 SHA-256（null/空跳过）
     * @param expectedSize 期望字节数（&lt;=0 跳过）
     */
    private void download(String version, String fileName, String apiKey, Path target,
                          String expectedSha, long expectedSize)
            throws IOException, InterruptedException {
        String url = baseUrl + DOWNLOAD_PATH + version
                + "?file=" + java.net.URLEncoder.encode(fileName, StandardCharsets.UTF_8);
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "*/*")
                .header("User-Agent", USER_AGENT)
                .header("Authorization", "Bearer " + apiKey)
                .GET()
                .build();
        HttpResponse<InputStream> response =
                http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        int status = response.statusCode();
        if (status != 200) {
            try (InputStream body = response.body()) {
                // 丢弃响应体
            }
            throw new IOException("下载失败 HTTP " + status + " (" + fileName + ")");
        }
        MessageDigest digest = newSha256();
        long total = 0L;
        byte[] buffer = new byte[8192];
        try (InputStream in = response.body();
             OutputStream out = Files.newOutputStream(target, StandardOpenOption.CREATE,
                     StandardOpenOption.TRUNCATE_EXISTING)) {
            int n;
            while ((n = in.read(buffer)) > 0) {
                total += n;
                if (total > MAX_MODEL_BYTES) {
                    throw new IOException("文件超过上限 " + MAX_MODEL_BYTES + " 字节: " + fileName);
                }
                digest.update(buffer, 0, n);
                out.write(buffer, 0, n);
            }
        }
        if (expectedSize > 0 && total != expectedSize) {
            throw new IOException("sizeBytes 不匹配: 期望 " + expectedSize + " 实际 " + total);
        }
        if (expectedSha != null && !expectedSha.isBlank()) {
            String actual = toHex(digest.digest());
            if (!actual.equalsIgnoreCase(expectedSha.trim())) {
                throw new IOException("sha256 不匹配: 期望 " + expectedSha + " 实际 " + actual);
            }
        }
    }


    // ---------------- 判定与辅助 ----------------

    /** 云端版本是否严格大于本地（SemVer 数值比较；本地缺失/非法视为需更新）。 */
    static boolean isNewer(String remoteVersion, String localVersion) {
        if (remoteVersion == null || remoteVersion.isBlank()) {
            return false;
        }
        if (localVersion == null || localVersion.isBlank()) {
            return true;
        }
        try {
            return SemanticVersion.compare(remoteVersion, localVersion) > 0;
        } catch (IllegalArgumentException invalid) {
            // 任一方非法：无法判定“严格更大”，保守不动，避免降级
            return false;
        }
    }

    /**
     * 目标版本是否低于本地当前版本（强制回滚判定前置条件）。
     *
     * <p>本地无版本（全新安装）或任一方版本号非法都返回 false：
     * 全新安装走正常下载路径即可，不构成“回退”；非法版本保守不动。</p>
     *
     * @param remoteVersion 云端 latest 指针版本
     * @param localVersion  本地已加载版本（可为 null）
     * @return 云端版本数值上严格低于本地时 true
     */
    static boolean isRollbackTarget(String remoteVersion, String localVersion) {
        if (remoteVersion == null || localVersion == null || localVersion.isBlank()) {
            return false;
        }
        try {
            return SemanticVersion.compare(remoteVersion, localVersion) < 0;
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private void recordFailure(String message) {
        int failures = consecutiveFailures.incrementAndGet();
        metricsIncrement("ai.model.update.failed");
        audit("AI_MODEL_UPDATE_FAILED", localVersion == null ? "" : localVersion, message);
        System.err.println("[ERROR] AI 模型热更新失败，已保留旧版: " + message);
        if (failures >= MAX_CONSECUTIVE_FAILURES) {
            pausedUntilMs = System.currentTimeMillis() + PAUSE_MILLIS;
            consecutiveFailures.set(0);
            System.err.println("[WARN] AI 模型连续更新失败 " + MAX_CONSECUTIVE_FAILURES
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
            // 指标链路故障不反噬更新主链路
        }
    }

    private void audit(String action, String target, String details) {
        if (auditLog == null) {
            return;
        }
        try {
            auditLog.record("system", "", action, target, details);
        } catch (RuntimeException ignored) {
            // 审计链路故障不反噬更新主链路
        }
    }

    /** 读取本地 {@code ai-model-meta.json}（文件缺失/损坏返回 null，绝不抛出）。 */
    private AiModelMeta readLocalMeta() {
        Path versionFile = aiDir.resolve(LOCAL_VERSION_FILE);
        if (!Files.isRegularFile(versionFile)) {
            return null;
        }
        try {
            return AiModelMeta.parse(Files.readString(versionFile));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** 落盘本地版本元数据（含 accuracy/trainSamples/releaseDate，供离线状态接口回读真实指标）。 */
    private void writeLocalVersion(AiModelMeta remote) throws IOException {
        StringBuilder sb = new StringBuilder(320);
        sb.append('{');
        sb.append("\"version\":\"").append(escape(remote.version())).append("\",");
        sb.append("\"sha256\":\"").append(escape(remote.sha256())).append("\",");
        sb.append("\"sizeBytes\":").append(remote.sizeBytes()).append(',');
        sb.append("\"modelFile\":\"").append(escape(remote.modelFile())).append("\",");
        sb.append("\"metaFile\":\"").append(escape(remote.metaFile())).append("\",");
        sb.append("\"accuracy\":").append(remote.accuracy()).append(',');
        sb.append("\"trainSamples\":").append(remote.trainSamples()).append(',');
        sb.append("\"releaseDate\":\"").append(escape(remote.releaseDate())).append('"');
        sb.append('}');
        atomicMove(aiDir.resolve(LOCAL_VERSION_FILE + ".tmp"), aiDir.resolve(LOCAL_VERSION_FILE),
                sb.toString());
    }

    /** 静默删除临时文件（清理失败不影响主流程，也不掩盖真实失败原因）。 */
    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // 忽略：临时文件残留无害，下次覆盖
        }
    }

    private static void atomicMove(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** 写临时文件后原子移动（供版本记录用）。 */
    private static void atomicMove(Path tmp, Path target, String content) throws IOException {
        Files.writeString(tmp, content, StandardCharsets.UTF_8);
        atomicMove(tmp, target);
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String escape(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String normalizeBase(String baseUrl) {
        String value = baseUrl == null || baseUrl.isBlank() ? DEFAULT_BASE_URL : baseUrl.trim();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }
}