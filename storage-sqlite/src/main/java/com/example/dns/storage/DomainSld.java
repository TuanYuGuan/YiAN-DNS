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

package com.example.dns.storage;

import java.util.Locale;
import java.util.Set;

/**
 * 二级域名（eTLD+1）提取器：纯 Java 21 原生实现，零第三方依赖。
 *
 * <p><b>为什么需要它？</b>日志里的原始域名可能是
 * {@code vqenkmvqnkpcbnbjnnji.dy.zzcdnx.com}，我们要统计的是可注册的二级域名
 * {@code zzcdnx.com}；DGA 场景下子域高度随机唯一，若不归并，海量日志会退化为
 * 「几乎每行一个域名」导致聚合体积爆炸。</p>
 *
 * <p><b>避坑红线</b>：绝不能简单 {@code split(".")} 取最后两段——那样
 * {@code a.b.com.cn} 会被错误拆成 {@code com.cn}。正确规则是：
 * <ol>
 *   <li>取最后两段；</li>
 *   <li>若倒数第二段是公共后缀标签（{@code com/net/org/gov/edu/co/ac}），
 *       则往左多取一段（取最后三段）。</li>
 * </ol>
 * 例如 {@code a.b.com.cn → b.com.cn}、{@code www.bbc.co.uk → bbc.co.uk}、
 * {@code foo.gov.cn → foo.gov.cn}、只有两段（{@code zzcdnx.com}）或单段
 * （{@code localhost}）时原样返回。</p>
 *
 * <p>本类返回小写、去尾点的归一化结果，与 {@code ai_dga_logs.domain} 写入口径一致。</p>
 */
public final class DomainSld {

    /**
     * 公共二级后缀标签集合（受控子集，非完整 Public Suffix List，满足零依赖约束）。
     * 命中即判定 `.label.tld` 为公共后缀，二级域名需再往左取一段。
     */
    private static final Set<String> SECOND_LEVEL_LABELS =
            Set.of("com", "net", "org", "gov", "edu", "co", "ac");

    private DomainSld() {
    }

    /**
     * 提取可注册二级域名（eTLD+1）。
     *
     * @param domain 原始域名（可带尾点、可有大小写）
     * @return 归一化二级域名（小写、去尾点）；null/空输入返回空串
     */
    public static String sld(String domain) {
        if (domain == null) {
            return "";
        }
        String d = domain.trim().toLowerCase(Locale.ROOT);
        if (d.endsWith(".")) {
            d = d.substring(0, d.length() - 1);
        }
        if (d.isEmpty()) {
            return "";
        }
        String[] parts = d.split("\\.");
        if (parts.length <= 2) {
            // 只有一段（localhost）或两段（zzcdnx.com）时本身已是二级域名
            return d;
        }
        String secondLast = parts[parts.length - 2];
        if (SECOND_LEVEL_LABELS.contains(secondLast)) {
            return parts[parts.length - 3] + "." + secondLast + "." + parts[parts.length - 1];
        }
        return secondLast + "." + parts[parts.length - 1];
    }
}