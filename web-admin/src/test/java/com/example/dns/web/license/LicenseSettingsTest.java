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

package com.example.dns.web.license;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 授权本地设置 Record 的归一化、掩码与默认态行为测试。
 */
class LicenseSettingsTest {

    // Test scenario: 默认设置（社区版）未绑定 Key、遥测开启、尚未告知，掩码为空串
    @Test
    void defaultsAreUnboundWithTelemetryEnabledAndNoticeUnseen() {
        LicenseSettings settings = LicenseSettings.defaults();

        assertEquals("", settings.apiKey());
        assertTrue(settings.telemetryEnabled(), "社区版默认开启遥测");
        assertFalse(settings.telemetryNoticeSeen(), "首次登录尚未告知");
        assertFalse(settings.hasApiKey());
        assertEquals("", settings.maskedApiKey());
    }

    // Test scenario: 等保二级默认关闭遥测（合规加强），告知状态仍为未确认
    @Test
    void defaultsRespectLevel2Enabled() {
        LicenseSettings level2 = LicenseSettings.defaults(true);

        assertEquals("", level2.apiKey());
        assertFalse(level2.telemetryEnabled(), "等保二级默认关闭遥测");
        assertFalse(level2.telemetryNoticeSeen());
        assertTrue(LicenseSettings.defaults(false).telemetryEnabled());
    }

    // Test scenario: 两参兼容构造默认未告知；构造入参为 null 时 Key 归一为空串，首尾空白被裁剪
    @Test
    void normalizesNullAndTrimsApiKey() {
        LicenseSettings nullKey = new LicenseSettings(null, true);
        assertEquals("", nullKey.apiKey());
        assertFalse(nullKey.hasApiKey());
        assertTrue(nullKey.telemetryEnabled(), "遥测开关与 Key 归一互不影响");
        assertFalse(nullKey.telemetryNoticeSeen(), "两参兼容构造默认未告知");

        LicenseSettings padded = new LicenseSettings("  yian-abc  ", false, true);
        assertEquals("yian-abc", padded.apiKey());
        assertTrue(padded.hasApiKey());
        assertFalse(padded.telemetryEnabled());
        assertTrue(padded.telemetryNoticeSeen());
    }

    // Test scenario: 长 Key 掩码保留前 4 位与后 4 位，中间固定 8 个星号
    @Test
    void masksLongApiKeyKeepingPrefixAndSuffix() {
        LicenseSettings settings = new LicenseSettings("yian1234567890abcd", false);

        assertEquals("yian********abcd", settings.maskedApiKey());
        assertFalse(settings.maskedApiKey().contains("1234567890"),
                "掩码不得泄露 Key 中段内容");
    }

    // Test scenario: 长度不超过 8 的 Key 整体掩码，避免通过掩码长度推断真实 Key
    @Test
    void masksShortApiKeyEntirely() {
        assertEquals("********", new LicenseSettings("abc12345", false).maskedApiKey());
        assertEquals("********", new LicenseSettings("abc", false).maskedApiKey());
    }
}