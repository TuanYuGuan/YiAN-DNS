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

package com.example.dns.filter.remote;

import com.example.dns.filter.client.ClientMatcher;

import java.util.Locale;

/**
 * 远程规则源格式探测：抽样非注释行，识别 Adblock、hosts、纯域名或混合格式。
 */
public final class RuleFormatDetector {

    private static final int SAMPLE_LINES = 80;

    private RuleFormatDetector() {
    }

    public static RuleFormat detect(String content) {
        if (content == null || content.isBlank()) {
            return RuleFormat.EMPTY;
        }
        int adblock = 0;
        int hosts = 0;
        int domains = 0;
        int sampled = 0;
        for (String line : content.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("!") || trimmed.startsWith("#")) {
                continue;
            }
            if (++sampled > SAMPLE_LINES) {
                break;
            }
            if (isAdblockLine(trimmed)) {
                adblock++;
            } else if (isHostsLine(trimmed)) {
                hosts++;
            } else if (isDomainLine(trimmed)) {
                domains++;
            }
        }
        int formats = (adblock > 0 ? 1 : 0) + (hosts > 0 ? 1 : 0) + (domains > 0 ? 1 : 0);
        if (formats == 0) {
            return RuleFormat.EMPTY;
        }
        if (formats > 1) {
            return RuleFormat.MIXED;
        }
        if (adblock > 0) {
            return RuleFormat.ADBLOCK;
        }
        return hosts > 0 ? RuleFormat.HOSTS : RuleFormat.DOMAINS;
    }

    private static boolean isAdblockLine(String line) {
        if (line.startsWith("||") || line.startsWith("@@") || line.startsWith("|http://")
                || line.startsWith("|https://")) {
            return true;
        }
        if (line.length() > 2 && line.startsWith("/") && line.endsWith("/")) {
            return true;
        }
        return line.indexOf('$') > 0 && line.indexOf(' ') < 0;
    }

    private static boolean isHostsLine(String line) {
        String[] tokens = line.split("\\s+");
        if (tokens.length < 2 || !isIpLiteral(tokens[0])) {
            return false;
        }
        for (int i = 1; i < tokens.length; i++) {
            String host = stripComment(tokens[i]);
            if (!host.isEmpty() && host.indexOf('.') > 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDomainLine(String line) {
        String[] tokens = line.split("\\s+");
        if (tokens.length != 1) {
            return false;
        }
        String domain = stripComment(tokens[0]).toLowerCase(Locale.ROOT);
        while (domain.endsWith(".")) {
            domain = domain.substring(0, domain.length() - 1);
        }
        if (domain.isEmpty() || domain.length() > 253) {
            return false;
        }
        String[] labels = domain.split("\\.", -1);
        if (labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) {
                return false;
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || c == '-' || c == '_')) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isIpLiteral(String token) {
        if (token.indexOf(':') >= 0) {
            return ClientMatcher.parseAddressBytes(token) != null;
        }
        String[] parts = token.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }
        return true;
    }

    private static String stripComment(String token) {
        int hash = token.indexOf('#');
        return hash < 0 ? token : token.substring(0, hash);
    }
}