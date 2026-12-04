/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.proxy.dga;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 语义化版本数值比较（防降级陷阱）单元测试。 */
class SemanticVersionTest {

    @Test
    void majorMinorPatchComparedNumericallyNotLexically() {
        // 关键陷阱：字符串 compareTo 会判 v1.9.0 > v1.10.0；数值比较必须判定 v1.10.0 > v1.9.0
        assertTrue(SemanticVersion.compare("v1.10.0", "v1.9.0") > 0, "v1.10.0 应大于 v1.9.0");
        assertTrue(SemanticVersion.compare("v1.9.0", "v1.10.0") < 0, "v1.9.0 应小于 v1.10.0");
        assertEquals(0, SemanticVersion.compare("v1.0.1", "v1.0.1"), "同版本应相等");
        assertTrue(SemanticVersion.compare("v2.0.0", "v1.99.99") > 0, "主版本优先");
        assertTrue(SemanticVersion.compare("v1.2.10", "v1.2.9") > 0, "补丁号数值比较");
    }

    @Test
    void toleratesLeadingVAndRejectsMalformed() {
        assertEquals(0, SemanticVersion.compare("1.0.0", "v1.0.0"), "前导 v 应被容忍");
        assertThrows(IllegalArgumentException.class, () -> SemanticVersion.parse("1.0"));
        assertThrows(IllegalArgumentException.class, () -> SemanticVersion.parse("v1.x.0"));
        assertThrows(IllegalArgumentException.class, () -> SemanticVersion.parse(""));
    }

    @Test
    void codenameSuffixIgnoredInComparison() {
        // 「主版本号-代号」产品格式（v1.0.2-Lite）：代号不参与数值比较
        assertEquals(0, SemanticVersion.compare("v1.0.2-Lite", "v1.0.2"));
        assertEquals(0, SemanticVersion.compare("v1.0.2-Lite", "v1.0.2-Chilimeg"));
        assertTrue(SemanticVersion.compare("v1.0.2-Lite", "v1.0.3") < 0,
                "带代号版本仍低于更高补丁版本");
        assertTrue(SemanticVersion.compare("v1.10.0-RC4", "v1.9.0-Lite") > 0,
                "数值红线在带代号场景成立");
        assertEquals("v1.0.2-Lite", SemanticVersion.parse("v1.0.2-Lite").toString(),
                "原始串必须保留");
    }
}