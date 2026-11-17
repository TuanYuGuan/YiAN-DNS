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

package com.example.dns.proxy.secure;

import java.security.Security;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * JDK 安全属性兼容策略。
 * 默认路径绝不触碰 {@code jdk.tls.disabledAlgorithms}；
 * 仅当用户显式开启 legacyRsaCompat 时，才移除 {@code TLS_RSA_*} 条目以恢复 RSA 密钥交换，
 * 同时强制保留 SSLv3 / TLSv1 / TLSv1.1 封杀（不兼容已淘汰协议）；关闭时还原 JDK 原始值。
 */
public final class TlsSecurityPolicy {

    static final String DISABLED_ALGORITHMS_KEY = "jdk.tls.disabledAlgorithms";

    static final List<String> LEGACY_PROTOCOLS = List.of("SSLv3", "TLSv1", "TLSv1.1");

    private static final String FALLBACK_DISABLED_ALGORITHMS =
            "SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, DH keySize < 1024, "
                    + "EC keySize < 224, 3DES_EDE_CBC, anon, NULL, ECDH";

    private static String originalDisabledAlgorithms;
    private static boolean compatApplied;

    private TlsSecurityPolicy() {
    }

    public static synchronized boolean compatApplied() {
        return compatApplied;
    }

    /**
     * 开启/关闭老旧客户端兼容：开启时移除 TLS_RSA_* 并确保旧协议仍在禁用列表；
     * 关闭时若此前放宽过则恢复 JDK 原始串，未放宽过则不做任何写操作。
     */
    public static synchronized void applyLegacyRsaCompat(boolean enabled) {
        if (!enabled) {
            if (!compatApplied) {
                return;
            }
            String current = Security.getProperty(DISABLED_ALGORITHMS_KEY);
            if (originalDisabledAlgorithms != null
                    && !Objects.equals(current, originalDisabledAlgorithms)) {
                Security.setProperty(DISABLED_ALGORITHMS_KEY, originalDisabledAlgorithms);
            }
            compatApplied = false;
            System.out.println("[INFO] 已恢复 JDK 默认 TLS 算法禁用列表");
            return;
        }
        if (originalDisabledAlgorithms == null) {
            String current = Security.getProperty(DISABLED_ALGORITHMS_KEY);
            originalDisabledAlgorithms = current == null || current.isBlank()
                    ? FALLBACK_DISABLED_ALGORITHMS : current;
        }
        String relaxed = relax(originalDisabledAlgorithms);
        if (!Objects.equals(Security.getProperty(DISABLED_ALGORITHMS_KEY), relaxed)) {
            Security.setProperty(DISABLED_ALGORITHMS_KEY, relaxed);
        }
        if (!compatApplied) {
            compatApplied = true;
            System.out.println("[WARN] 已启用老旧客户端兼容：TLS_RSA_* 已从 "
                    + DISABLED_ALGORITHMS_KEY + " 移除（仍封杀 SSLv3/TLSv1/TLSv1.1）");
        }
    }

    /** 移除 TLS_RSA_* 条目并补齐 SSLv3/TLSv1/TLSv1.1，保留其余原有约束（3DES/RC4 等仍禁用）。 */
    static String relax(String disabledAlgorithms) {
        Set<String> tokens = new LinkedHashSet<>();
        for (String token : splitTokens(disabledAlgorithms)) {
            String trimmed = token.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String lower = trimmed.toLowerCase(Locale.ROOT);
            if (lower.startsWith("tls_rsa_") || lower.equals("tls_rsa")) {
                continue;
            }
            tokens.add(trimmed);
        }
        for (String protocol : LEGACY_PROTOCOLS) {
            boolean present = tokens.stream().anyMatch(token -> token.equalsIgnoreCase(protocol));
            if (!present) {
                tokens.add(protocol);
            }
        }
        return String.join(", ", tokens);
    }

    /** 安全属性允许逗号续行，按行与逗号拆分。 */
    private static List<String> splitTokens(String raw) {
        List<String> tokens = new ArrayList<>();
        for (String line : raw.split("\\R")) {
            for (String part : line.split(",")) {
                tokens.add(part);
            }
        }
        return tokens;
    }
}