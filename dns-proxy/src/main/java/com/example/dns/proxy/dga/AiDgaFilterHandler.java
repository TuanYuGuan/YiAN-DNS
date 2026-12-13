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

import com.example.dns.api.DnsRequest;
import com.example.dns.api.DnsResponse;
import com.example.dns.config.AiDgaMode;
import com.example.dns.core.response.ResponseFactory;
import com.example.dns.storage.AiDgaLogService;

import java.util.concurrent.atomic.AtomicReference;

/**
 * AI 疑似 DGA 检测拦截器（双运行模式，由 {@code filter.aiDgaMode} 决定）。
 *
 * <p>在黑白名单短路之后、缓存/上游转发之前被 {@code DnsHandlerPipeline} 调用，
 * 对查询 QNAME 跑 1D-CNN 推理，按模式处置：</p>
 * <ul>
 *   <li><b>{@link AiDgaMode#OBSERVE}</b>（默认）：仅记录日志与告警，
 *       返回 {@code null} 放行后续流程，<b>绝不修改 DNS 响应报文</b>；</li>
 *   <li><b>{@link AiDgaMode#BLOCK}</b>：概率 {@code > filter.aiDgaThreshold} 时
 *       返回 NXDOMAIN 拦截响应，阻断缓存与上游转发（观察日志与云端上报照常）；
 *       命中 AI 拦截白名单（云端降噪）的域名豁免于推理与拦截。</li>
 * </ul>
 *
 * <p><b>热路径</b>：模式判定为一次 {@code volatile} 枚举读 + 分支，纳秒级零分配；
 * 即使模型异常或模式误配也静默放行（降级方向永远是"少拦截"）。</p>
 *
 * <p>本类本身不持有缓冲，推理零分配由 {@link CnnInferenceEngine} 的 ThreadLocal 保证；
 * 仅在命中阈值时分配一条轻量 {@link com.example.dns.storage.AiDgaLogRecord} 入队。</p>
 */
public final class AiDgaFilterHandler {

    /** AI-DGA 拦截原因口径（查询日志 causeType；系统唯一 AI 拦截类型）。 */
    public static final String CAUSE_AI_DGA_BLOCK = "AI_DGA_BLOCK";
    /** AI-DGA 拦截原因列文案（查询日志 matchedRule）。 */
    public static final String RULE_AI_DGA_BLOCK = "AI 拦截（疑似 DGA）";

    /** 一次 AI 判定结果（不可变）：BLOCK 命中高危时非 null，{@code null}=放行。 */
    public record Verdict(DnsResponse response, String causeType, String matchedRule) {
    }

    private final AtomicReference<CnnInferenceEngine> engineRef;
    private final AiDgaLogService logService;
    private volatile boolean enabled;
    private volatile double threshold;
    /** 运行模式（对应 filter.aiDgaMode，默认 OBSERVE）：一次 volatile 读，热路径零成本。 */
    private volatile AiDgaMode mode = AiDgaMode.OBSERVE;
    /** AI 拦截白名单（可为 null）：命中域名跳过推理与上报（降噪，不影响解析）。 */
    private volatile AiAllowlistUpdater allowlist;
    /** 云端众包上报器（可为 null）：高危判定后异步入队（仅 domain+probability）。 */
    private volatile AiThreatReporter threatReporter;

    /**
     * @param engine     1D-CNN 推理引擎（非 null）
     * @param logService AI 疑似威胁日志异步落盘服务（可为 null：仅推理不落盘，用于无 SQLite 场景）
     * @param enabled    是否启用（对应 {@code filter.aiDgaEnabled}）
     * @param threshold  落盘阈值（对应 {@code filter.aiDgaThreshold}，钳制到 (0,1]）
     */
    public AiDgaFilterHandler(CnnInferenceEngine engine, AiDgaLogService logService,
                              boolean enabled, double threshold) {
        this(engine == null ? null : new AtomicReference<>(engine), logService, enabled, threshold);
    }

    /**
     * 共享引擎引用构造：热更新器与观察拦截器共用同一 {@link AtomicReference}，
     * 热替换时对同一引用 {@code set} 新引擎，查询热路径 {@code get} 一次即见新版本。
     *
     * <p><b>空引擎合法</b>（v1.1.5-Beta2 纯云端下发模式）：jar 不再内置模型权重，
     * 首次启动无本地缓存时以 {@code ref.get()==null} 挂载——检测对每次查询直接
     * 放行，直到 {@link AiModelUpdater} 从云端命中并 {@code set} 引擎后自动生效。</p>
     *
     * @param engineRef  共享引擎引用（非 null；初始引擎可为 null=待云端热装载）
     * @param logService AI 疑似威胁日志异步落盘服务（可为 null）
     * @param enabled    是否启用
     * @param threshold  落盘阈值（钳制到 (0,1]）
     */
    public AiDgaFilterHandler(AtomicReference<CnnInferenceEngine> engineRef,
                              AiDgaLogService logService, boolean enabled, double threshold) {
        if (engineRef == null) {
            throw new IllegalArgumentException("engineRef is required");
        }
        this.engineRef = engineRef;
        this.logService = logService;
        this.enabled = enabled;
        this.threshold = clampThreshold(threshold);
    }

    /**
     * 对一次查询执行 AI 疑似 DGA 检测并按运行模式处置（保留旧签名：
     * 仅关心响应报文的调用方使用本方法；流水线需要拦截原因口径时用
     * {@link #inspectVerdict}）。
     *
     * <p>OBSERVE 恒返回 {@code null}（放行）；BLOCK 且 {@code probability > 阈值}
     * 时返回 NXDOMAIN 拦截响应。返回值之外的任何路径（未启用/白名单豁免/
     * 模型异常）均为 {@code null}，绝不改变查询走向。</p>
     *
     * @param request 当前 DNS 请求（非 null）
     * @return 拦截响应（仅 BLOCK 命中高危时非 null）；{@code null}=放行
     */
    public DnsResponse inspect(DnsRequest request) {
        Verdict verdict = inspectVerdict(request);
        return verdict == null ? null : verdict.response();
    }

    /**
     * 全量判定入口（流水线唯一调用点）：云端 AI 白名单豁免 → 1D-CNN 推理 → 按模式处置。
     *
     * <ul>
     *   <li>白名单命中或 {@code probability <= 阈值} → 返回 {@code null} 放行；</li>
     *   <li>{@link AiDgaMode#BLOCK} 且超阈值 → 返回携带 {@link #CAUSE_AI_DGA_BLOCK}
     *       口径的 NXDOMAIN；</li>
     *   <li>{@link AiDgaMode#OBSERVE} 超阈值 → 落盘/上报后仍返回 {@code null}
     *       （只留痕、绝不下断）。</li>
     * </ul>
     *
     * @param request 当前 DNS 请求（非 null）
     * @return 拦截判定（含响应报文与查询日志原因口径）；{@code null}=放行
     */
    public Verdict inspectVerdict(DnsRequest request) {
        if (!enabled || request == null) {
            return null;
        }
        String domain = request.normalizedQname();
        if (domain == null || domain.isEmpty()) {
            return null;
        }
        // 云端 AI 白名单降噪豁免：命中即跳过推理/上报（流水线第 3 层已兜底，
        // 此处为直接调用 handler 的场景保留同口径防御）。
        AiAllowlistUpdater al = this.allowlist;
        if (al != null && al.matches(domain)) {
            return null;
        }
        CnnInferenceEngine engine = engineRef.get();
        if (engine == null) {
            return null;
        }
        float probability;
        try {
            probability = engine.predict(domain);
        } catch (RuntimeException e) {
            // 检测链路自愈：模型异常绝不反噬 DNS 主链路（宁可漏拦不误断网）
            return null;
        }
        if (Float.isNaN(probability) || probability <= threshold) {
            return null;
        }
        if (logService != null) {
            logService.record(request.clientAddress(), domain, probability);
        }
        // 众包上报（独立开关）：仅 domain+probability 入有界队列即返回
        AiThreatReporter reporter = this.threatReporter;
        if (reporter != null) {
            reporter.report(domain, probability);
        }
        // BLOCK 模式高危直断 NXDOMAIN；OBSERVE 恒放行（先记后放）
        if (mode == AiDgaMode.BLOCK) {
            return new Verdict(ResponseFactory.nxdomain(request.id()),
                    CAUSE_AI_DGA_BLOCK, RULE_AI_DGA_BLOCK);
        }
        return null;
    }

    /** 热更新启用开关（对应 {@code filter.aiDgaEnabled} 配置变更）。 */
    public void updateEnabled(boolean value) {
        this.enabled = value;
    }

    /** 热更新落盘阈值（对应 {@code filter.aiDgaThreshold} 配置变更）。 */
    public void updateThreshold(double value) {
        this.threshold = clampThreshold(value);
    }

    /**
     * 热更新运行模式（对应 {@code filter.aiDgaMode} 配置变更，免重启即刻生效）。
     *
     * @param value 新运行模式；null 净化为 {@link AiDgaMode#OBSERVE}（安全方向）
     */
    public void updateMode(AiDgaMode value) {
        this.mode = value == null ? AiDgaMode.OBSERVE : value;
    }

    /** 当前运行模式。 */
    public AiDgaMode mode() {
        return mode;
    }

    /** 当前挂接的云端 AI 白名单（未挂接为 null；流水线第 3 层判定用）。 */
    public AiAllowlistUpdater allowlist() {
        return allowlist;
    }

    /**
     * 挂接/摘除 AI 拦截白名单（装配与测试注入；null=不做降噪豁免）。
     *
     * @param allowlist 白名单更新器（热路径读其 volatile 集合，无锁）
     */
    public void setAllowlist(AiAllowlistUpdater allowlist) {
        this.allowlist = allowlist;
    }

    /**
     * 挂接/摘除云端众包上报器（装配与测试注入；null=不上报）。
     *
     * @param threatReporter 上报器（内部 volatile 开关，热路径仅一次 offer）
     */
    public void setThreatReporter(AiThreatReporter threatReporter) {
        this.threatReporter = threatReporter;
    }

    /** 当前挂接的众包上报器（未挂接为 null）。 */
    public AiThreatReporter threatReporter() {
        return threatReporter;
    }

    /** 当前是否启用。 */
    public boolean enabled() {
        return enabled;
    }

    /** 当前落盘阈值。 */
    public double threshold() {
        return threshold;
    }

    private static double clampThreshold(double value) {
        if (!(value > 0.0 && value <= 1.0)) {
            return 0.90;
        }
        return value;
    }
}