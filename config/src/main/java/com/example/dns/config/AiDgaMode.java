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

package com.example.dns.config;

import java.util.Locale;

/**
 * AI 引擎运行模式（{@code filter.aiDgaMode}）。
 *
 * <ul>
 *   <li>{@link #OBSERVE}（默认）：只记录日志与告警，<b>绝不拦截</b>任何 DNS 请求；</li>
 *   <li>{@link #BLOCK}：命中高危（{@code probability > aiDgaThreshold}）时返回
 *       NXDOMAIN 阻断，并同样记录观察日志；被云端白名单降噪豁免的域名不拦截。</li>
 * </ul>
 *
 * <p><b>强制降级兜底</b>：配置文件误填非法值时 {@link #parse} 静默降级
 * {@link #OBSERVE} 并打 WARN——拦截决策的容错方向永远是"少拦截"。</p>
 */
public enum AiDgaMode {

    /** 观察模式：仅告警不拦截。 */
    OBSERVE,

    /** 拦截模式：高危域名直接 NXDOMAIN。 */
    BLOCK;

    /**
     * 宽松解析（大小写不敏感、trim）。
     *
     * <p>缺失/空白 → 返回 {@code fallback}（不打 WARN，属正常默认路径）；
     * 非空但非法 → WARN + 强制 {@link #OBSERVE}。</p>
     *
     * @param raw      配置原文（可为 null）
     * @param fallback 缺省回退值（通常为当前已生效值）
     * @return 解析后的模式，永不为 null
     */
    public static AiDgaMode parse(String raw, AiDgaMode fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback == null ? OBSERVE : fallback;
        }
        String value = raw.trim().toUpperCase(Locale.ROOT);
        for (AiDgaMode mode : values()) {
            if (mode.name().equals(value)) {
                return mode;
            }
        }
        System.err.println("[WARN] filter.aiDgaMode 取值非法(\"" + raw
                + "\")，强制降级为 OBSERVE（观察模式），DNS 响应不受影响");
        return OBSERVE;
    }
}