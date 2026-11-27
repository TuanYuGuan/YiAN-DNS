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

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * 客户端遥测上报器：每 15 分钟向 API-Server 上报最小集指标。
 *
 * <p><b>上报策略</b>（2026-11-25 口径，2026-11-27 增补设备码与降级）：</p>
 * <ul>
 *   <li><b>社区版（未绑定 API Key）</b>：强制匿名上报，不受“允许遥测”开关影响，
 *       携带 {@link InstanceUuidManager} 提供的设备码 {@code uuidCode}（硬件指纹
 *       SHA-256 前 32 位）与请求头 {@code X-Client-UUID}，<b>不再依赖
 *       Authorization: Bearer API Key</b>；</li>
 *   <li><b>授权版（已绑定 API Key）</b>：仅在“允许遥测”开启时上报，同时携带
 *       Bearer 与设备码；</li>
 *   <li><b>授权版 Key 失效（HTTP 401/403）</b>：自动降级为匿名上报（仍携带
 *       {@code uuidCode}）。遥测只含聚合指标，不含域名与 IP，因此降级不会引入
 *       新的隐私面；同时避免一个失效 Key 阻断整条遥测链路。</li>
 * </ul>
 *
 * <p><b>兼容</b>：旧装配（仅注入 {@link ClientIdentityStore}）仍走历史
 * {@code /v1/telemetry/anonymous} 端点；新装配注入 {@link InstanceUuidManager}
 * 后统一走 {@code /v1/telemetry} + {@code X-Client-UUID}。</p>
 *
 * <p>字段：版本/JDK/运行时长/查询数/拦截数/峰值 QPS/延迟 P50-P999，
 * <b>不含域名与客户端 IP</b>。上报失败只记 WARN，绝不影响 DNS 服务。</p>
 *
 * <p><b>线程安全</b>：单守护线程串行执行；数据由 {@link Snapshot} 不可变快照提供。
 * 上报从不进入 DNS 查询主线程。</p>
 */
public final class TelemetryReporter implements AutoCloseable {

    /** 上报指标快照（由装配方从 metrics/performance 读取）。 */
    public record Snapshot(long queryTotal, long blockedTotal, double peakQps,
                           double latencyP50Ms, double latencyP95Ms,
                           double latencyP99Ms, double latencyP999Ms) {

        /** 兼容构造：无延迟分位时按 0 处理（旧调用点）。 */
        public Snapshot(long queryTotal, long blockedTotal, double peakQps) {
            this(queryTotal, blockedTotal, peakQps, 0d, 0d, 0d, 0d);
        }
    }

    private static final long INTERVAL_MINUTES = 15L;

    private final ApiLicenseClient client;
    private final LicenseSettingsStore settings;
    private final ClientIdentityStore identity;
    private final InstanceUuidManager uuidManager;
    private final Supplier<Snapshot> snapshotSupplier;
    private final String clientVersion;
    private final long startedAtMs = System.currentTimeMillis();

    private volatile ScheduledExecutorService scheduler;

    /** 兼容构造（无匿名标识）：社区版匿名上报时设备码为空串。 */
    public TelemetryReporter(ApiLicenseClient client, LicenseSettingsStore settings,
                             Supplier<Snapshot> snapshotSupplier, String clientVersion) {
        this(client, settings, (ClientIdentityStore) null, snapshotSupplier, clientVersion);
    }

    /**
     * 旧装配构造（仅 {@link ClientIdentityStore}）：设备码缺失时回退历史匿名端点。
     *
     * @param client           官方 API 客户端
     * @param settings         授权/遥测设置
     * @param identity         历史匿名标识（可为 {@code null}）
     * @param snapshotSupplier 指标快照提供者
     * @param clientVersion    客户端版本号
     */
    public TelemetryReporter(ApiLicenseClient client, LicenseSettingsStore settings,
                             ClientIdentityStore identity,
                             Supplier<Snapshot> snapshotSupplier, String clientVersion) {
        this.client = client;
        this.settings = settings;
        this.identity = identity;
        this.uuidManager = null;
        this.snapshotSupplier = snapshotSupplier;
        this.clientVersion = clientVersion == null ? "" : clientVersion;
    }

    /**
     * 推荐装配构造：注入基于硬件指纹的持久化设备码。
     *
     * @param client           官方 API 客户端
     * @param settings         授权/遥测设置
     * @param uuidManager      实例设备码管理器（{@code <dataDir>/instance.uuid}）
     * @param snapshotSupplier 指标快照提供者
     * @param clientVersion    客户端版本号
     */
    public TelemetryReporter(ApiLicenseClient client, LicenseSettingsStore settings,
                             InstanceUuidManager uuidManager,
                             Supplier<Snapshot> snapshotSupplier, String clientVersion) {
        this.client = client;
        this.settings = settings;
        this.identity = null;
        this.uuidManager = uuidManager;
        this.snapshotSupplier = snapshotSupplier;
        this.clientVersion = clientVersion == null ? "" : clientVersion;
    }

    /** 启动周期上报（幂等且线程安全）；首次延迟一个周期，避免启动即发请求。 */
    public synchronized void start() {
        if (scheduler != null) {
            return;
        }
        ScheduledExecutorService next = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "license-telemetry");
            thread.setDaemon(true);
            return thread;
        });
        scheduler = next;
        next.scheduleWithFixedDelay(this::reportSafely, INTERVAL_MINUTES,
                INTERVAL_MINUTES, TimeUnit.MINUTES);
    }

    /** 是否已启动（测试/诊断用）。 */
    boolean isStarted() {
        return scheduler != null;
    }

    /**
     * 单次上报结果（供 Web 管理端区分“授权上报 / 匿名降级上报”）。
     *
     * @param status    API-Server HTTP 状态码；{@code 0} 表示本次未发起请求
     * @param anonymous 是否使用匿名端点
     * @param degraded  是否因 API Key 无效（401/403）从授权端点降级到匿名端点
     */
    public record ReportOutcome(int status, boolean anonymous, boolean degraded) {

        /** 是否被 API-Server 接受（2xx）。 */
        public boolean accepted() {
            return status >= 200 && status < 300;
        }
    }

    /**
     * 立即执行一次上报（测试与手动触发用）。
     *
     * @throws Exception 网络故障
     */
    public void reportOnce() throws Exception {
        ReportOutcome outcome = reportNowDetailed();
        if (outcome.status() > 0 && !outcome.accepted()) {
            System.err.println("[WARN] 遥测上报被拒绝 HTTP " + outcome.status());
        }
    }

    /**
     * 立即执行一次上报并返回授权服务器状态码（兼容旧调用点）。
     *
     * @return HTTP 状态码；未开启遥测 / 无指标快照时返回 {@code 0}
     * @throws Exception 网络故障
     */
    public int reportNow() throws Exception {
        return reportNowDetailed().status();
    }

    /**
     * 立即执行一次上报并返回结构化结果（Web 管理端“立即上报”按钮使用）。
     *
     * <p><b>降级契约</b>：授权版携带 Key 上报被 401/403 拒绝时，自动改用匿名端点
     * （仍携带设备码）重试一次；仅在匿名端点也被拒绝时才向上返回失败状态码。
     * 网络故障（连接超时/中断）不触发降级，原样抛出由调用方映射 502。</p>
     *
     * <p>社区版（未绑定 API Key）始终匿名上报；授权版需开启允许遥测。</p>
     *
     * @return 上报结果；未开启遥测 / 无指标快照时 {@code status=0}
     * @throws Exception 网络故障（由调用方映射 502）
     */
    public ReportOutcome reportNowDetailed() throws Exception {
        LicenseSettings current = settings.current();
        Snapshot snapshot = snapshotSupplier.get();
        if (snapshot == null) {
            return new ReportOutcome(0, false, false);
        }
        long uptimeSeconds = Math.max(0L, (System.currentTimeMillis() - startedAtMs) / 1000L);
        String uuidCode = uuidCode();
        if (current.hasApiKey()) {
            if (!current.telemetryEnabled()) {
                return new ReportOutcome(0, false, false);
            }
            int status = client.reportTelemetry(current.apiKey(), uuidCode, clientVersion,
                    uptimeSeconds, snapshot.queryTotal(), snapshot.blockedTotal(),
                    snapshot.peakQps(), snapshot.latencyP50Ms(), snapshot.latencyP95Ms(),
                    snapshot.latencyP99Ms(), snapshot.latencyP999Ms());
            if (status == 401 || status == 403) {
                // Key 失效不应阻断遥测：聚合指标本就不含域名/IP，匿名端点可安全接收
                System.err.println("[WARN] 授权版遥测被拒绝（HTTP " + status
                        + "），自动降级为匿名上报（不含域名与客户端 IP）");
                int anonymousStatus = reportAnonymous(snapshot, uptimeSeconds, uuidCode);
                return new ReportOutcome(anonymousStatus, true, true);
            }
            return new ReportOutcome(status, false, false);
        }
        // 社区版：强制匿名上报（不看遥测开关）
        return new ReportOutcome(reportAnonymous(snapshot, uptimeSeconds, uuidCode), true, false);
    }

    /**
     * 当前实例设备码：优先硬件指纹管理器，其次旧 {@code clientId}（兼容装配）。
     *
     * @return 32 位十六进制设备码；未装配时为空串
     */
    private String uuidCode() {
        if (uuidManager != null) {
            return uuidManager.uuidCode();
        }
        return identity == null ? "" : identity.clientId();
    }

    /**
     * 走匿名上报（社区版与授权失效降级共用）。
     *
     * <p>设备码合法时走 {@code /v1/telemetry} + {@code X-Client-UUID}；
     * 为空或格式非法（旧装配）时由 {@link ApiLicenseClient} 回退历史匿名端点。</p>
     *
     * @param snapshot      指标快照
     * @param uptimeSeconds 运行时长（秒）
     * @param uuidCode      实例设备码（可为空串）
     * @return API-Server HTTP 状态码
     * @throws Exception 网络故障
     */
    private int reportAnonymous(Snapshot snapshot, long uptimeSeconds, String uuidCode)
            throws Exception {
        return client.reportAnonymousTelemetry(uuidCode, clientVersion, uptimeSeconds,
                snapshot.queryTotal(), snapshot.blockedTotal(), snapshot.peakQps(),
                snapshot.latencyP50Ms(), snapshot.latencyP95Ms(),
                snapshot.latencyP99Ms(), snapshot.latencyP999Ms());
    }

    private void reportSafely() {
        try {
            reportOnce();
        } catch (Exception e) {
            System.err.println("[WARN] 遥测上报失败: " + e.getMessage());
        }
    }

    @Override
    public synchronized void close() {
        ScheduledExecutorService current = scheduler;
        if (current != null) {
            current.shutdownNow();
            scheduler = null;
        }
    }
}