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
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 授权设置持久化测试：默认态（社区版开/二级关）、存量显式值保留、
 * 告知状态持久化、原子写盘、null 参数保持原值、空串清除绑定、损坏文件容错。
 */
class LicenseSettingsStoreTest {

    @TempDir
    Path tempDir;

    // Test scenario: license.json 不存在时回退社区版默认（遥测开、未告知），且不会凭空创建文件
    @Test
    void missingFileFallsBackToDefaults() {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);

        assertEquals(LicenseSettings.defaults(), store.current());
        assertTrue(store.current().telemetryEnabled());
        assertFalse(store.current().telemetryNoticeSeen());
        assertFalse(Files.exists(dataDir.resolve("license.json")),
                "仅读取时不应写入授权文件");
    }

    // Test scenario: 等保二级下文件缺失默认关闭遥测
    @Test
    void missingFileWithLevel2FallsBackToTelemetryDisabled() {
        LicenseSettingsStore store = new LicenseSettingsStore(tempDir.resolve("data"), () -> true);

        assertEquals(LicenseSettings.defaults(true), store.current());
        assertFalse(store.current().telemetryEnabled());
        assertFalse(store.current().telemetryNoticeSeen());
    }

    // Test scenario: 更新 Key、遥测开关与告知状态后原子落盘，重新构造实例可读回同样的值
    @Test
    void persistsKeyAndTelemetryAcrossInstances() throws Exception {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);

        LicenseSettings updated = store.update("  yian-abcdefgh  ", true, true)
                ? store.current() : null;

        assertEquals("yian-abcdefgh", updated.apiKey(), "Key 应写入前裁剪空白");
        assertTrue(updated.telemetryEnabled());
        assertTrue(updated.telemetryNoticeSeen());
        assertEquals(updated, store.current());

        Path file = dataDir.resolve("license.json");
        assertTrue(Files.isRegularFile(file), "更新后应生成 license.json");
        String raw = Files.readString(file, StandardCharsets.UTF_8);
        assertTrue(raw.contains("\"apiKey\":\"yian-abcdefgh\""), raw);
        assertTrue(raw.contains("\"telemetryEnabled\":true"), raw);
        assertTrue(raw.contains("\"telemetryNoticeSeen\":true"), raw);

        LicenseSettingsStore reloaded = new LicenseSettingsStore(dataDir);
        assertEquals("yian-abcdefgh", reloaded.current().apiKey());
        assertTrue(reloaded.current().telemetryEnabled());
        assertTrue(reloaded.current().telemetryNoticeSeen());
    }

    // Test scenario: 参数为 null 表示保持原值，可只改单个字段
    @Test
    void nullArgumentsKeepExistingValues() {
        LicenseSettingsStore store = new LicenseSettingsStore(tempDir);
        assertTrue(store.update("key-123456789", true), "写盘成功应返回 true");

        assertTrue(store.update(null, null), "保持原值的写入也应成功");
        LicenseSettings unchanged = store.current();
        assertEquals("key-123456789", unchanged.apiKey());
        assertTrue(unchanged.telemetryEnabled());
        assertFalse(unchanged.telemetryNoticeSeen());

        assertTrue(store.update(null, false));
        LicenseSettings telemetryOff = store.current();
        assertEquals("key-123456789", telemetryOff.apiKey());
        assertFalse(telemetryOff.telemetryEnabled());
    }

    // Test scenario: 空串清除绑定，但保留遥测开关与已告知状态，并同步到磁盘
    @Test
    void emptyKeyClearsBindingAndKeepsTelemetry() {
        LicenseSettingsStore store = new LicenseSettingsStore(tempDir);
        assertTrue(store.update("key-123456789", true, true));

        assertTrue(store.update("", null));
        LicenseSettings cleared = store.current();

        assertFalse(cleared.hasApiKey());
        assertTrue(cleared.telemetryEnabled(), "清除 Key 不应关闭遥测开关");
        assertTrue(cleared.telemetryNoticeSeen(), "清除 Key 不应重置已告知状态");
        assertEquals("", cleared.maskedApiKey());

        LicenseSettingsStore reloaded = new LicenseSettingsStore(tempDir);
        assertFalse(reloaded.current().hasApiKey());
        assertTrue(reloaded.current().telemetryEnabled());
        assertTrue(reloaded.current().telemetryNoticeSeen());
    }

    // Test scenario: 首启告知确认幂等持久化
    @Test
    void markTelemetryNoticeSeenIsIdempotent() {
        LicenseSettingsStore store = new LicenseSettingsStore(tempDir);
        assertFalse(store.current().telemetryNoticeSeen());

        assertTrue(store.markTelemetryNoticeSeen());
        assertTrue(store.current().telemetryNoticeSeen());
        assertTrue(store.current().telemetryEnabled(), "确认告知不得改动遥测开关");
        assertTrue(store.markTelemetryNoticeSeen());
        assertTrue(new LicenseSettingsStore(tempDir).current().telemetryNoticeSeen());
    }

    // Test scenario: 旧版 license.json 缺少 telemetryEnabled 键时按 level2 决定默认态
    @Test
    void missingTelemetryKeyUsesLevel2Default() throws Exception {
        Path dir = tempDir.resolve("legacy");
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("license.json"),
                "{\"apiKey\":\"\",\"telemetryNoticeSeen\":false}", StandardCharsets.UTF_8);

        assertTrue(new LicenseSettingsStore(dir, () -> false).current().telemetryEnabled());
        assertFalse(new LicenseSettingsStore(dir, () -> true).current().telemetryEnabled());
    }

    // Test scenario: 存量显式关闭的开关在 level2 关闭后仍保留 false（不擅自打开）
    @Test
    void explicitFalseTelemetryIsPreserved() throws Exception {
        Path dir = tempDir.resolve("explicit");
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("license.json"),
                "{\"apiKey\":\"\",\"telemetryEnabled\":false,\"telemetryNoticeSeen\":true}",
                StandardCharsets.UTF_8);

        LicenseSettings settings = new LicenseSettingsStore(dir, () -> false).current();
        assertFalse(settings.telemetryEnabled(), "显式 false 必须尊重");
        assertTrue(settings.telemetryNoticeSeen());
    }

    // Test scenario: 文件内容为非法 JSON 或非对象时回退默认值而不抛异常
    @Test
    void corruptedFileFallsBackToDefaults() throws Exception {
        Path dir = tempDir.resolve("broken");
        Files.createDirectories(dir);

        Files.writeString(dir.resolve("license.json"), "{not-json", StandardCharsets.UTF_8);
        assertEquals(LicenseSettings.defaults(), new LicenseSettingsStore(dir).current());
        assertEquals(LicenseSettings.defaults(true),
                new LicenseSettingsStore(dir, () -> true).current());

        Files.writeString(dir.resolve("license.json"), "[1,2,3]", StandardCharsets.UTF_8);
        assertEquals(LicenseSettings.defaults(), new LicenseSettingsStore(dir).current());
    }

    // Test scenario: 数据目录无法创建（同名普通文件占位）时写入返回 false，
    // 内存快照保持旧值（禁止出现“内存已改、重启丢失”的假成功）
    @Test
    void persistFailureKeepsPreviousSnapshotAndReportsFailure() throws Exception {
        Path occupied = tempDir.resolve("occupied");
        Files.writeString(occupied, "not-a-directory", StandardCharsets.UTF_8);

        LicenseSettingsStore store = new LicenseSettingsStore(occupied);
        assertFalse(store.update("key-abcdefgh", true), "写盘失败必须返回 false");
        assertEquals(LicenseSettings.defaults(), store.current(),
                "写盘失败不得更新内存快照");
    }
}