/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.web.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 等保二端口令策略纯函数测试：
 * <ol>
 *   <li>开关关闭：完全沿用历史 6-128 规则（含 6 位无复杂度口令通过）；</li>
 *   <li>开关开启：≥8 位 + 四类中至少三类 + 禁用户名 + 禁弱口令；</li>
 *   <li>90 天过期：刚满 90 天不算过期，超过 1ms 才算；未知时间（0）不判过期；</li>
 *   <li>登录引导改密：旧弱口令在开启后被标记需改密，关闭后恢复原行为。</li>
 * </ol>
 */
class PasswordPolicyTest {

    private static final long DAY = 24L * 3_600_000L;

    // ===== 开关关闭：历史行为逐字节保持 =====

    @Test
    @DisplayName("关闭等保：6 位口令通过（历史策略），5 位拒绝")
    void legacyLengthPolicyUnchanged() {
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice", "abc123", false));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> PasswordPolicy.validate("alice", "abc12", false));
        assertTrue(error.getMessage().contains("6-128"));
        // 历史策略不检查复杂度：全小写 6 位同样通过
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice", "aaaaaa", false));
    }

    @Test
    @DisplayName("关闭等保：弱口令/用户名相同不拦截")
    void legacySkipsLevel2Rules() {
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice6", "alice6", false),
                "关闭时用户名相同不拦截（历史策略无此规则）");
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice", "12345678", false));
        assertFalse(PasswordPolicy.expired(System.currentTimeMillis() - 365 * DAY,
                System.currentTimeMillis(), false));
        assertFalse(PasswordPolicy.needsChange("alice", "aaaaaa", 0L, false,
                System.currentTimeMillis(), false));
    }

    // ===== 开关开启：等保二级基线 =====

    @Test
    @DisplayName("开启等保：8 位四类口令通过")
    void level2AcceptsCompliantPassword() {
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice", "Abcd123!", true));
        assertTrue(PasswordPolicy.compliant("alice", "Abcd123!"));
    }

    @Test
    @DisplayName("开启等保：字母+数字三类（无特殊字符）通过，两类拒绝")
    void level2RequiresThreeCategories() {
        assertDoesNotThrow(() -> PasswordPolicy.validate("alice", "Abcdefg1", true));
        assertTrue(PasswordPolicy.compliant("alice", "Abcdefg1"));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> PasswordPolicy.validate("alice", "abcdefg1", true));
        assertTrue(error.getMessage().contains("至少三类"));
        assertFalse(PasswordPolicy.compliant("alice", "abcdefg1"));
    }

    @Test
    @DisplayName("开启等保：7 位拒绝（历史 6 位下限不再适用）")
    void level2RejectsShortPassword() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> PasswordPolicy.validate("alice", "Abcd12!", true));
        assertTrue(error.getMessage().contains("至少 8"));
    }

    @Test
    @DisplayName("开启等保：与用户名相同（忽略大小写）拒绝")
    void level2RejectsUsernameAsPassword() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> PasswordPolicy.validate("Alice123!", "Alice123!", true));
        assertTrue(error.getMessage().contains("用户名"));
        // 大小写不同但内容一致同样拒绝；加后缀则不算“相同”
        assertFalse(PasswordPolicy.compliant("Alice123!", "aLiCe123!"));
        assertDoesNotThrow(() -> PasswordPolicy.validate("Alice123!", "Alice123!@2026", true));
    }

    @Test
    @DisplayName("开启等保：内置弱口令拒绝（即使长度/复杂度达标）")
    void level2RejectsCommonWeakPassword() {
        assertFalse(PasswordPolicy.compliant("alice", "Passw0rd"));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> PasswordPolicy.validate("alice", "Passw0rd", true));
        assertTrue(error.getMessage().contains("弱口令"));
        assertFalse(PasswordPolicy.compliant("alice", "Admin@123"));
    }

    @Test
    @DisplayName("等保过期：满 90 天不算，超过 1ms 才算；未知时间不判过期")
    void expiryBoundary() {
        long now = 1_800_000_000_000L;
        assertFalse(PasswordPolicy.expired(now - PasswordPolicy.MAX_AGE_MS, now, true));
        assertTrue(PasswordPolicy.expired(now - PasswordPolicy.MAX_AGE_MS - 1, now, true));
        assertFalse(PasswordPolicy.expired(0L, now, true), "迁移前未知不判过期");
    }

    @Test
    @DisplayName("登录引导改密：旧弱口令仅在开启后标记；合规且未过期不标记")
    void needsChangeMatrix() {
        long now = 1_800_000_000_000L;
        assertTrue(PasswordPolicy.needsChange("alice", "abc123", 0L, false, now, true),
                "旧 6 位弱口令在开启后必须引导改密");
        assertFalse(PasswordPolicy.needsChange("alice", "Abcd123!", now - DAY, false, now, true),
                "合规且 1 天前改密不标记");
        assertTrue(PasswordPolicy.needsChange("alice", "Abcd123!",
                now - PasswordPolicy.MAX_AGE_MS - 1, false, now, true), "过期标记");
        assertTrue(PasswordPolicy.needsChange("alice", "Abcd123!", 0L, true, now, false),
                "数据库强制改密标志与开关无关");
        assertFalse(PasswordPolicy.needsChange("alice", "abc123", 0L, false, now, false),
                "关闭时旧口令不被标记");
    }
}