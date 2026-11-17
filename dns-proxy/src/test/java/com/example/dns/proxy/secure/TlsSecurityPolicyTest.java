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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.security.Security;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TlsSecurityPolicyTest {

    private static final String KEY = "jdk.tls.disabledAlgorithms";

    @AfterEach
    void restore() {
        TlsSecurityPolicy.applyLegacyRsaCompat(false);
    }

    @Test
    void 默认不修改安全属性() {
        TlsSecurityPolicy.applyLegacyRsaCompat(false);
        String before = Security.getProperty(KEY);
        TlsSecurityPolicy.applyLegacyRsaCompat(false);
        assertEquals(before, Security.getProperty(KEY), "默认关闭时不得改写 JDK 禁用列表");
        assertFalse(TlsSecurityPolicy.compatApplied());
    }

    @Test
    void 开启兼容移除TLS_RSA但保留旧协议封杀() {
        String before = Security.getProperty(KEY);
        TlsSecurityPolicy.applyLegacyRsaCompat(true);
        String relaxed = Security.getProperty(KEY);

        assertFalse(containsToken(relaxed, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
                "TLS_RSA_* 应已从禁用列表移除: " + relaxed);
        assertTrue(containsToken(relaxed, "SSLv3"), "SSLv3 必须保持封杀: " + relaxed);
        assertTrue(containsToken(relaxed, "TLSv1"), "TLSv1 必须保持封杀: " + relaxed);
        assertTrue(containsToken(relaxed, "TLSv1.1"), "TLSv1.1 必须保持封杀: " + relaxed);
        assertTrue(containsToken(relaxed, "3DES_EDE_CBC"), "3DES 仍应封杀: " + relaxed);
        assertTrue(TlsSecurityPolicy.compatApplied());

        TlsSecurityPolicy.applyLegacyRsaCompat(false);
        assertEquals(before, Security.getProperty(KEY), "关闭兼容后应恢复 JDK 原始禁用列表");
    }

    @Test
    void 宽松处理保留非RSA条目并补齐旧协议() {
        String relaxed = TlsSecurityPolicy.relax(
                "TLSv1.2, TLS_RSA_WITH_AES_128_CBC_SHA,RC4, 3DES_EDE_CBC");
        assertFalse(containsToken(relaxed, "TLS_RSA_WITH_AES_128_CBC_SHA"));
        assertTrue(containsToken(relaxed, "TLSv1.2"));
        assertTrue(containsToken(relaxed, "RC4"));
        assertTrue(containsToken(relaxed, "3DES_EDE_CBC"));
        assertTrue(containsToken(relaxed, "SSLv3"));
        assertTrue(containsToken(relaxed, "TLSv1"));
        assertTrue(containsToken(relaxed, "TLSv1.1"));
    }

    @Test
    void 默认套件不含TLS_RSA且兼容模式追加() {
        List<String> modern = TlsPolicy.cipherSuites(false);
        assertTrue(modern.stream().noneMatch(s -> startsWithIgnoreCase(s, "TLS_RSA_")),
                "默认不得下发 TLS_RSA_*: " + modern);

        List<String> legacy = TlsPolicy.cipherSuites(true);
        assertTrue(legacy.stream().anyMatch(s -> s.equals("TLS_RSA_WITH_AES_128_GCM_SHA256")));
        assertTrue(legacy.containsAll(modern), "兼容模式应保留全部现代套件");
    }

    private static boolean containsToken(String list, String token) {
        for (String part : list.split(",")) {
            if (part.trim().equalsIgnoreCase(token)) {
                return true;
            }
        }
        return false;
    }

    private static boolean startsWithIgnoreCase(String value, String prefix) {
        return value.toLowerCase(Locale.ROOT).startsWith(prefix.toLowerCase(Locale.ROOT));
    }
}