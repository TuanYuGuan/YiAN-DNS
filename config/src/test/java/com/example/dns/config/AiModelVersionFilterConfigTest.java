/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 */

package com.example.dns.config;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * filter.aiModelVersion 新键口径单测：默认 auto、非法净化回退、合法值保留、
 * 旧签名兼容（配置面永不因脏值炸启动——record 净化，不新增校验失败面）。
 */
class AiModelVersionFilterConfigTest {

    private static DnsConfig.FilterConfig with(String version) {
        return new DnsConfig.FilterConfig(List.of(), List.of(), List.of(), List.of(),
                false, 0.9, version);
    }

    @Test
    void defaultsToAuto() {
        assertEquals("auto", DnsConfig.FilterConfig.defaults().aiModelVersion());
        assertEquals("auto", with(null).aiModelVersion());
        assertEquals("auto", with("   ").aiModelVersion());
        assertEquals("auto", with("auto").aiModelVersion());
    }

    @Test
    void sanitizesGarbageToAuto() {
        assertEquals("auto", with("bogus").aiModelVersion());
        assertEquals("auto", with("AUTO").aiModelVersion()); // 大小写严格：仅小写 auto
        assertEquals("auto", with("v1.2").aiModelVersion()); // 段数不足
        assertEquals("auto", with("1.2.3").aiModelVersion()); // 缺 v 前缀
        assertEquals("auto", with("v1.2.3.4").aiModelVersion());
        assertEquals("auto", with("v1.2.x").aiModelVersion());
        assertEquals("auto", with("/opt/models/v1").aiModelVersion()); // 路径注入形态
        assertEquals("auto", with("v1.0.2-").aiModelVersion());        // 空后缀
        assertEquals("auto", with("v1.0.2-Lite_x").aiModelVersion());  // 后缀含下划线
        assertEquals("auto", with("v1.0.2-Lite Beta").aiModelVersion()); // 后缀含空格
        assertEquals("auto", with("v1.0.2-" + "a".repeat(33)).aiModelVersion()); // 后缀超长
        assertEquals("auto", with("v1.0.2--Lite").aiModelVersion());   // 双连字符后非法起头
    }

    @Test
    void keepsCodenameSuffixVersions() {
        // 管理端选择「主版本号-代号」形态必须原样保留（与 API-Server AiModelStore 同口径）
        assertEquals("v1.0.2-Lite", with("v1.0.2-Lite").aiModelVersion());
        assertEquals("v1.0.6-Chilimeg", with("  v1.0.6-Chilimeg  ").aiModelVersion());
        assertEquals("v1.0.2-RC1", with("v1.0.2-RC1").aiModelVersion());
        assertEquals("v1.0.2-Beta2", with("v1.0.2-Beta2").aiModelVersion());
        assertEquals("v1.0.2-" + "a".repeat(32), with("v1.0.2-" + "a".repeat(32)).aiModelVersion());
    }

    @Test
    void keepsValidSemverAndTrims() {
        assertEquals("v2.0.1", with("  v2.0.1  ").aiModelVersion());
        assertEquals("v1.10.0", with("v1.10.0").aiModelVersion());
        assertEquals("v0.0.0", with("v0.0.0").aiModelVersion());
    }

    @Test
    void legacySignaturesDefaultToAuto() {
        assertEquals("auto", new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of()).aiModelVersion());
        assertEquals("auto", new DnsConfig.FilterConfig(List.of(), List.of(), List.of(),
                List.of(), true, 0.8).aiModelVersion());
    }
}