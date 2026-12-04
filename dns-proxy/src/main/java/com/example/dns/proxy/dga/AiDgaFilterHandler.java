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
 * <p>在过滤引擎未命中之后、缓存/上游转发之前被 {@code DnsHandlerPipeline} 调用，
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
     * 放行（{@link #inspect} 判空），直到 {@link AiModelUpdater} 从云端命中并
     * {@code set} 引擎后自动生效，全程免重启。</p>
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
     * 对一次查询执行 AI 疑似 DGA 检测并按运行模式处置。
     *
     * <p>OBSERVE 恒返回 {@code null}（放行）；BLOCK 且 {@code probability > 阈值}
     * 时返回 NXDOMAIN 拦截响应。返回值之外的任何路径（未启用/白名单豁免/模型异常）
     * 均为 {@code null}，绝不改变查询走向。</p>
     *
     * @param request 当前 DNS 请求（非 null）
     * @return 拦截响应（仅 BLOCK 命中高危时非 null）；{@code null}=放行
     */
    public DnsResponse inspect(DnsRequest request) {
        if (!enabled || request == null) {
            return null;
        }
        String domain = request.normalizedQname();
        if (domain == null || domain.isEmpty()) {
            return null;
        }
        // 降噪豁免：云端 AI 拦截白名单命中的域名（后缀/通配归一匹配）不进
        // 推理与上报——解析走向不受影响，观察日志噪声消除（更新器缺席则跳过）
        AiAllowlistUpdater allowlist = this.allowlist;
        if (allowlist != null && allowlist.matches(domain)) {
            return null;
        }
        final float probability;
        CnnInferenceEngine engine = engineRef.get();
        if (engine == null) {
            return null;
        }
        boolean blocking = mode == AiDgaMode.BLOCK;
        try {
            probability = engine.predict(domain);
        } catch (RuntimeException e) {
            // 检测链路必须自愈：模型异常绝不能反噬 DNS 主链路（含拦截模式，
            // 推理不可用时宁可漏拦也不误断网）
            return null;
        }
        if (probability > threshold) {
            if (logService != null) {
                logService.record(request.clientAddress(), domain, probability);
            }
            // 众包上报（独立开关 filter.aiReportEnabled）：仅 domain+probability
            // 入有界队列即返回，队列满丢弃、网络失败弃批，绝不阻塞解析线程
            AiThreatReporter reporter = this.threatReporter;
            if (reporter != null) {
                reporter.report(domain, probability);
            }
            // BLOCK 模式高危直断 NXDOMAIN（观察日志与上报照常，先记后断）；
            // OBSERVE 恒放行——判定与降级方向由配置模式唯一决定
            if (blocking) {
                return ResponseFactory.nxdomain(request.id());
            }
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