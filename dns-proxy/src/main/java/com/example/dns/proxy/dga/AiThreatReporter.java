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

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * AI 疑似威胁众包上报器（客户端侧，<b>纯异步、绝不阻塞 DNS 解析</b>）。
 *
 * <p>{@link AiDgaFilterHandler} 判定高危（{@code probability > filter.aiDgaThreshold}）
 * 且 {@code filter.aiReportEnabled=true} 时调用 {@link #report} 把
 * {@code (domain, probability)} 投递进 {@link LinkedBlockingQueue}（容量 1000）；
 * 后台<b>虚拟线程</b>按「每 5 分钟或积压达 100 条」打包为
 * {@code [{"domain":"...","probability":0.99}]} 上报
 * {@code POST /api/v1/ai/report}（Bearer API Key）。</p>
 *
 * <p><b>绝对隐私红线</b>：载荷<b>必须且仅能</b>包含 {@code domain} 与
 * {@code probability} 两个字段——不含设备信息、IP、时间戳等任何附加键，
 * 服务端对越界字段一律 400 拒收。</p>
 *
 * <p><b>防阻塞红线</b>（与 {@code AsyncLogFlusher}/{@link AiAllowlistUpdater}
 * 同哲学）：队列满直接丢弃（WARN 每 10 秒至多一条节流），HTTP 短连接 5 秒
 * 超时、失败即弃批次（best-effort 降噪样本，无重试、无积压回灌），
 * DNS 查询线程最多付出一次无锁竞争的 {@code offer}。</p>
 *
 * <p><b>线程安全</b>：{@code report} 可被任意多条查询虚拟线程并发调用；
 * 消费循环单线程；{@link #start}/{@link #close} 幂等且互斥。</p>
 */
public final class AiThreatReporter implements AutoCloseable {

    /** 一条待上报记录（隐私最小集：仅域名 + 恶意概率）。 */
    public record ThreatRecord(String domain, double probability) {
    }

    /** 上报队列容量（超出即丢弃，绝不反压 DNS 主链路）。 */
    static final int QUEUE_CAPACITY = 1000;

    /** 单批条数阈值：积压达到该值即刻发送，不等周期。 */
    static final int BATCH_SIZE = 100;

    /** 定时冲刷周期（毫秒）。 */
    static final long FLUSH_INTERVAL_MILLIS = 5L * 60_000L;

    /** 上报端点（6060 公共 API，Bearer API Key 鉴权）。 */
    static final String REPORT_PATH = "/api/v1/ai/report";

    /** HTTP 超时（红线：短连接 5 秒，失败即弃）。 */
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final String USER_AGENT = "YiANDNS-AiThreatReporter/1.0";

    /** 队列满 WARN 节流窗口（毫秒），与观察日志 drop 告警口径一致。 */
    private static final long WARN_THROTTLE_MILLIS = 10_000L;

    private final Supplier<String> apiKeySupplier;
    private final String baseUrl;
    private final MetricsRegistry metrics;
    private final long flushIntervalMillis;
    private final HttpClient http;

    private final LinkedBlockingQueue<ThreatRecord> queue =
            new LinkedBlockingQueue<>(QUEUE_CAPACITY);
    private final AtomicLong droppedTotal = new AtomicLong();
    private final AtomicLong lastDropWarnMs = new AtomicLong();
    private final AtomicBoolean started = new AtomicBoolean();

    private volatile boolean enabled;
    private volatile boolean running;
    private volatile Thread worker;
    private volatile long lastFlushMs = System.currentTimeMillis();

    /**
     * @param apiKeySupplier API Key 来源（社区版无 Key：批次静默丢弃，不构成失败）
     * @param baseUrl        API-Server 基址（与模型/白名单更新器同源）
     * @param metrics        指标注册表（可 null）
     * @param enabled        初始开关（对应 {@code filter.aiReportEnabled}）
     */
    public AiThreatReporter(Supplier<String> apiKeySupplier, String baseUrl,
                            MetricsRegistry metrics, boolean enabled) {
        this(apiKeySupplier, baseUrl, metrics, enabled, FLUSH_INTERVAL_MILLIS);
    }

    /** 测试构造：可缩短冲刷周期以验证调度语义。 */
    AiThreatReporter(Supplier<String> apiKeySupplier, String baseUrl,
                     MetricsRegistry metrics, boolean enabled, long flushIntervalMillis) {
        this.apiKeySupplier = apiKeySupplier;
        String base = baseUrl == null || baseUrl.isBlank()
                ? AiModelUpdater.DEFAULT_BASE_URL : baseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        this.baseUrl = base;
        this.metrics = metrics;
        this.enabled = enabled;
        this.flushIntervalMillis =
                flushIntervalMillis > 0 ? flushIntervalMillis : FLUSH_INTERVAL_MILLIS;
        this.http = HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * DNS 热路径入口：入队一条高危研判（非阻塞）。
     *
     * <p>未启用直接返回；队列满丢弃计数 + 节流 WARN。本方法<b>零网络、零锁</b>
     * （仅 {@code offer} 的 CAS 竞争），耗时上界微秒级。</p>
     *
     * @param domain      疑似高危域名（QNAME，可带尾点，方法内归一）
     * @param probability 模型恶意概率
     */
    public void report(String domain, double probability) {
        if (!enabled || domain == null || domain.isEmpty()) {
            return;
        }
        ThreatRecord record = new ThreatRecord(domain, probability);
        if (!queue.offer(record)) {
            long dropped = droppedTotal.incrementAndGet();
            metricsIncrement("ai.threat.report.dropped");
            long now = System.currentTimeMillis();
            long last = lastDropWarnMs.get();
            if (now - last >= WARN_THROTTLE_MILLIS && lastDropWarnMs.compareAndSet(last, now)) {
                System.err.println("[WARN] AI 威胁上报队列已满（容量 " + QUEUE_CAPACITY
                        + "），丢弃新增记录（累计丢弃 " + dropped + " 条，不影响 DNS 解析）");
            }
        }
    }

    /** 启动后台虚拟线程消费循环（幂等）。开关关闭时线程仅空等，不产生网络流量。 */
    public synchronized void start() {
        if (started.get() || !enabled) {
            return;
        }
        if (!started.compareAndSet(false, true)) {
            return;
        }
        running = true;
        lastFlushMs = System.currentTimeMillis();
        Thread thread = Thread.ofVirtual().name("ai-threat-reporter").start(this::loop);
        worker = thread;
    }

    /**
     * 热更新开关（对应 {@code filter.aiReportEnabled} 配置变更）。
     *
     * @param value 新开关值；首次开启时自动拉起消费线程
     */
    public synchronized void updateEnabled(boolean value) {
        this.enabled = value;
        if (value) {
            start();
        }
    }

    /** 当前是否启用。 */
    public boolean enabled() {
        return enabled;
    }

    /** 队列当前积压（诊断/测试用）。 */
    public int pending() {
        return queue.size();
    }

    /** 累计因队列满丢弃的条数（诊断/测试用）。 */
    public long droppedTotal() {
        return droppedTotal.get();
    }

    /**
     * 立即冲刷一批（≤ {@value #BATCH_SIZE} 条）——测试与手动触发用。
     *
     * @return 实际发送条数（0 = 无积压或未绑定 Key 被丢弃 / 发送失败）
     */
    public int flushNow() {
        return flushOnce();
    }

    @Override
    public synchronized void close() {
        running = false;
        Thread current = worker;
        if (current != null) {
            current.interrupt();
            worker = null;
        }
        started.set(false);
    }

    /** 消费主循环：poll(剩余到下个冲刷点) → 条件满足即 drainTo 发送；退出前排空残量。 */
    private void loop() {
        try {
            while (running) {
                long now = System.currentTimeMillis();
                long wait = lastFlushMs + flushIntervalMillis - now;
                if (wait < 1L) {
                    wait = 1L;
                }
                ThreatRecord head;
                try {
                    head = queue.poll(wait, java.util.concurrent.TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    if (!running) {
                        break;
                    }
                    continue;
                }
                if (!running) {
                    break;
                }
                if (head != null) {
                    queue.offer(head); // 回队首保序；极端竞争下满则丢该条（计数在 offer 失败无感）
                }
                long sinceLast = System.currentTimeMillis() - lastFlushMs;
                if (queue.size() >= BATCH_SIZE || sinceLast >= flushIntervalMillis) {
                    flushOnce();
                    lastFlushMs = System.currentTimeMillis();
                }
            }
        } catch (RuntimeException unexpected) {
            System.err.println("[WARN] AI 威胁上报循环异常退出（不影响 DNS 服务）: "
                    + unexpected.getMessage());
        } finally {
            // 关停前排空残量做最后一次 best-effort 上报
            while (!queue.isEmpty()) {
                if (flushOnce() == 0) {
                    break;
                }
            }
        }
    }

    /**
     * 取一批并发送（同步、可测试）。失败/无 Key 直接弃批次，绝不重试堆积。
     *
     * @return 已发送条数；0 = 无积压 / 无 Key / 发送失败
     */
    private int flushOnce() {
        if (queue.isEmpty()) {
            return 0;
        }
        List<ThreatRecord> batch = new ArrayList<>(BATCH_SIZE);
        queue.drainTo(batch, BATCH_SIZE);
        if (batch.isEmpty()) {
            return 0;
        }
        String apiKey = apiKeySupplier == null ? null : apiKeySupplier.get();
        if (apiKey == null || apiKey.isBlank()) {
            // 社区版未绑定 Key：无从上报（不构成失败计数，样本随批次丢弃）
            warnThrottled("未绑定 API Key，丢弃 AI 威胁上报批次 " + batch.size() + " 条");
            return 0;
        }
        return send(apiKey, batch) ? batch.size() : 0;
    }

    /** 组包 + POST；任何结果都收敛为 boolean，异常绝不上抛。 */
    private boolean send(String apiKey, List<ThreatRecord> batch) {
        String payload = buildPayload(batch);
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + REPORT_PATH))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json; charset=utf-8")
                .header("Accept", "application/json")
                .header("User-Agent", USER_AGENT)
                .header("Authorization", "Bearer " + apiKey)
                .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                .build();
        try {
            HttpResponse<String> response =
                    http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                metricsIncrement("ai.threat.report.success");
                return true;
            }
            metricsIncrement("ai.threat.report.failed");
            warnThrottled("AI 威胁上报被拒绝 HTTP " + status + "（弃批次 "
                    + batch.size() + " 条，不影响 DNS 解析）");
            return false;
        } catch (IOException e) {
            metricsIncrement("ai.threat.report.failed");
            warnThrottled("AI 威胁上报失败（弃批次 " + batch.size() + " 条）: " + e.getMessage());
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** 手写极简 JSON 组包（零依赖红线）：仅 domain + probability 两键。 */
    static String buildPayload(List<ThreatRecord> batch) {
        StringBuilder sb = new StringBuilder(32 + 64 * batch.size());
        sb.append('[');
        for (int i = 0; i < batch.size(); i++) {
            ThreatRecord record = batch.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"domain\":\"").append(escape(record.domain()))
                    .append("\",\"probability\":")
                    .append(String.format(Locale.ROOT, "%.6f", record.probability()))
                    .append('}');
        }
        return sb.append(']').toString();
    }

    /** JSON 字符串转义（引号/反斜杠/控制字符），防止畸形 QNAME 破坏载荷。 */
    static String escape(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length() + 8);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private void warnThrottled(String message) {
        long now = System.currentTimeMillis();
        long last = lastDropWarnMs.get();
        if (now - last >= WARN_THROTTLE_MILLIS && lastDropWarnMs.compareAndSet(last, now)) {
            System.err.println("[WARN] " + message);
        }
    }

    private void metricsIncrement(String name) {
        if (metrics == null) {
            return;
        }
        try {
            metrics.incrementCounter(name);
        } catch (RuntimeException ignored) {
            // 指标链路故障不反噬上报链路
        }
    }
}