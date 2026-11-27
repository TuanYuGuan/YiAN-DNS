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
 * 授权设置持久化测试：默认值回退、原子写盘、null 参数保持原值、空串清除绑定、损坏文件容错。
 */
class LicenseSettingsStoreTest {

    @TempDir
    Path tempDir;

    // Test scenario: license.json 不存在时回退默认值，且不会凭空创建文件
    @Test
    void missingFileFallsBackToDefaults() {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);

        assertEquals(LicenseSettings.defaults(), store.current());
        assertFalse(Files.exists(dataDir.resolve("license.json")),
                "仅读取时不应写入授权文件");
    }

    // Test scenario: 更新 Key 与遥测开关后原子落盘，重新构造实例可读回同样的值
    @Test
    void persistsKeyAndTelemetryAcrossInstances() throws Exception {
        Path dataDir = tempDir.resolve("data");
        LicenseSettingsStore store = new LicenseSettingsStore(dataDir);

        LicenseSettings updated = store.update("  yian-abcdefgh  ", true) ? store.current() : null;

        assertEquals("yian-abcdefgh", updated.apiKey(), "Key 应写入前裁剪空白");
        assertTrue(updated.telemetryEnabled());
        assertEquals(updated, store.current());

        Path file = dataDir.resolve("license.json");
        assertTrue(Files.isRegularFile(file), "更新后应生成 license.json");
        String raw = Files.readString(file, StandardCharsets.UTF_8);
        assertTrue(raw.contains("\"apiKey\":\"yian-abcdefgh\""), raw);
        assertTrue(raw.contains("\"telemetryEnabled\":true"), raw);

        LicenseSettingsStore reloaded = new LicenseSettingsStore(dataDir);
        assertEquals("yian-abcdefgh", reloaded.current().apiKey());
        assertTrue(reloaded.current().telemetryEnabled());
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

        assertTrue(store.update(null, false));
        LicenseSettings telemetryOff = store.current();
        assertEquals("key-123456789", telemetryOff.apiKey());
        assertFalse(telemetryOff.telemetryEnabled());
    }

    // Test scenario: 空串清除绑定，但保留遥测开关，并同步到磁盘
    @Test
    void emptyKeyClearsBindingAndKeepsTelemetry() {
        LicenseSettingsStore store = new LicenseSettingsStore(tempDir);
        assertTrue(store.update("key-123456789", true));

        assertTrue(store.update("", null));
        LicenseSettings cleared = store.current();

        assertFalse(cleared.hasApiKey());
        assertTrue(cleared.telemetryEnabled(), "清除 Key 不应关闭遥测开关");
        assertEquals("", cleared.maskedApiKey());

        LicenseSettingsStore reloaded = new LicenseSettingsStore(tempDir);
        assertFalse(reloaded.current().hasApiKey());
        assertTrue(reloaded.current().telemetryEnabled());
    }

    // Test scenario: 文件内容为非法 JSON 或非对象时回退默认值而不抛异常
    @Test
    void corruptedFileFallsBackToDefaults() throws Exception {
        Path dir = tempDir.resolve("broken");
        Files.createDirectories(dir);

        Files.writeString(dir.resolve("license.json"), "{not-json", StandardCharsets.UTF_8);
        assertEquals(LicenseSettings.defaults(), new LicenseSettingsStore(dir).current());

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