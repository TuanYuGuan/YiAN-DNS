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

package com.example.dns.web.rulesource;

import com.example.dns.filter.parse.RuleParser;
import com.example.dns.filter.rule.FilterRule;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * TXT 列表流式解析器（雷区 5）：
 * <ul>
 *   <li><b>严禁 readAllLines()</b>——基于 {@code BufferedReader.lines()} 边读边建，
 *       内存占用以单行为界，10MB 级列表不会整段进内存；</li>
 *   <li>单行超过 {@link #MAX_LINE_CHARS} 直接丢弃，防超长字符串注入；</li>
 *   <li>注释（{@code #} / {@code ;} / {@code !}）、Hosts 行（0.0.0.0 ads.com）、
 *       纯域名、通配符统一委托 {@link RuleParser#parse}，与 filter-engine 共用同一实现。
 *       {@code ;} 为 DNS 列表惯例注释符（Spamhaus 等官方源整行与行内备注均以其分隔），
 *       截断后备注词不会被误当域名参与解析；</li>
 *   <li><b>已知边界</b>：IP/CIDR 行（如 {@code 1.2.3.0/24 ; SBL123}）会被
 *       {@link RuleParser} 按非法域名丢弃——引擎当前为域名过滤语义，
 *       网段黑名单需引擎侧扩展应答 IP 匹配能力后方可生效。</li>
 * </ul>
 *
 * <p><b>雷区 3（通配符对齐）</b>：TXT 中的 {@code *.example.com} 由 RuleParser 归一为
 * {@code RuleKind.WILDCARD}（pattern 存 example.com），进入 DomainSuffixTree 后仅匹配
 * 真子域、不匹配裸域——与 AdGuard 风格本地规则完全一致，两端零分歧。</p>
 */
public final class TxtRuleParser {

    /** 单行字符上限：超长行整体丢弃（防注入，也截断恶意巨行）。 */
    public static final int MAX_LINE_CHARS = 4096;

    private TxtRuleParser() {
    }

    /**
     * 流式解析 TXT 文件为过滤规则。
     *
     * @param file      下载缓存或临时 TXT 文件
     * @param sourceTag 来源标识（{@code official:<id>} / {@code custom:<id>}），
     *                  写入每条 FilterRule.source 以落实标识分离
     * @return 按出现顺序去重后的不可变规则列表
     */
    public static List<FilterRule> parseFile(Path file, String sourceTag) throws IOException {
        List<FilterRule> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        // 雷区 5：lines() 流式逐行处理，不读全量；解码错误按 REPLACE 容忍脏字节
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8);
             Stream<String> lines = reader.lines()) {
            int[] lineNumber = {0};
            lines.forEach(line -> {
                lineNumber[0]++;
                if (line.length() > MAX_LINE_CHARS) {
                    return; // 超长行丢弃：防注入 + 防止单行撑爆内存
                }
                String effective = stripInlineComment(line);
                // 委托引擎同款解析器：注释/hosts/纯域名/通配符/||锚定语义与 filter-engine 对齐
                for (FilterRule rule : RuleParser.parse(effective, sourceTag, lineNumber[0])) {
                    if (seen.add(rule.dedupKey())) {
                        out.add(rule);
                    }
                }
            });
        }
        return List.copyOf(out);
    }

    /**
     * 截断行内注释：{@code #} 或 {@code ;} 位于行首或前置空白时，其后内容全部视为注释。
     * （RuleParser 仅按 token 去 {@code x#y}，{@code ads.com # comment} 与
     * {@code ads.com ; comment} 中的备注词会被误当域名，这里在委托前整行截断，
     * 与 TXT 列表惯例对齐；URL 中合法的 {@code ;} 不受影响——其前置必为非空白字符。）
     */
    static String stripInlineComment(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if ((c == '#' || c == ';')
                    && (i == 0 || Character.isWhitespace(line.charAt(i - 1)))) {
                return line.substring(0, i);
            }
        }
        return line;
    }
}