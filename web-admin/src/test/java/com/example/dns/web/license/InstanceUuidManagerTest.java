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
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 实例设备码持久化测试。
 *
 * <p>验收口径：</p>
 * <ul>
 *   <li>首次启动生成 32 位小写十六进制并落盘 {@code <dataDir>/instance.uuid}；</li>
 *   <li>重启（同一目录再次构造）设备码保持不变 —— 掉电/强杀后仍复用文件值；</li>
 *   <li>文件损坏/非法内容时重新生成合法设备码；</li>
 *   <li>落盘内容仅哈希值，不含明文 MAC、主机名或 IP；</li>
 *   <li>原子写不残留临时文件。</li>
 * </ul>
 */
public class InstanceUuidManagerTest {

    @TempDir
    Path tempDir;

    // Test scenario: 首次启动生成合法 32 位设备码并写入 instance.uuid
    @Test
    void createsAndPersistsUuidCode() throws Exception {
        InstanceUuidManager manager = new InstanceUuidManager(tempDir);

        String code = manager.uuidCode();
        assertTrue(InstanceFingerprint.isValidUuidCode(code),
                "设备码必须是 32 位小写十六进制: " + code);
        assertFalse(code.contains("-"), "设备码不得含 UUID 连字符");
        assertTrue(Files.isRegularFile(manager.file()), "必须落盘 instance.uuid");
        assertEquals(code, Files.readString(manager.file(), StandardCharsets.UTF_8),
                "文件内容必须与内存设备码一致");
        assertEquals(tempDir.resolve("instance.uuid").toAbsolutePath(), manager.file());
    }

    // Test scenario: 重启/掉电后同一目录复用已落盘设备码，不重新生成
    @Test
    void reusesPersistedUuidCodeAcrossRestarts() throws Exception {
        String first = new InstanceUuidManager(tempDir).uuidCode();
        String second = new InstanceUuidManager(tempDir).uuidCode();
        String third = new InstanceUuidManager(tempDir).uuidCode();

        assertEquals(first, second, "第二次启动必须复用落盘值");
        assertEquals(second, third, "多次重启设备码必须稳定");
    }

    // Test scenario: 文件损坏（非 32 位十六进制）时重新生成合法设备码并覆盖
    @Test
    void regeneratesWhenFileIsCorrupted() throws Exception {
        Path file = tempDir.resolve("instance.uuid");
        Files.writeString(file, "not-a-valid-device-code", StandardCharsets.UTF_8);

        InstanceUuidManager manager = new InstanceUuidManager(tempDir);

        assertTrue(InstanceFingerprint.isValidUuidCode(manager.uuidCode()));
        assertEquals(manager.uuidCode(),
                Files.readString(file, StandardCharsets.UTF_8), "损坏文件必须被合法值覆盖");
    }

    // Test scenario: 设备码脱敏 —— 落盘内容仅哈希，不含 MAC/主机名/IP 等明文特征
    @Test
    void persistedContentContainsNoHardwareOrHostDetails() throws Exception {
        InstanceUuidManager manager = new InstanceUuidManager(tempDir);
        String content = Files.readString(manager.file(), StandardCharsets.UTF_8);

        assertTrue(InstanceFingerprint.isValidUuidCode(content),
                "落盘内容只能是 32 位哈希: " + content);
        assertFalse(content.contains(":"), "不得出现 MAC 冒号分隔格式");
        assertFalse(content.contains("."), "不得出现 IP 点分格式");
        assertFalse(content.toUpperCase(java.util.Locale.ROOT).contains("DESKTOP"),
                "不得出现主机名明文");
    }

    // Test scenario: 原子写不残留 *.tmp 临时文件
    @Test
    void atomicWriteLeavesNoTempFiles() throws Exception {
        new InstanceUuidManager(tempDir);

        try (var stream = Files.list(tempDir)) {
            List<String> names = stream.map(p -> p.getFileName().toString()).toList();
            assertEquals(List.of("instance.uuid"), names, "目录应仅保留最终文件: " + names);
        }
    }

    // Test scenario: 随机兜底与硬件哈希输出同构且互不相同（容器内 UUID 唯一性）
    @Test
    void randomFallbackIsWellFormedAndDistinct() {
        String first = InstanceFingerprint.randomUuidCode();
        String second = InstanceFingerprint.randomUuidCode();

        assertTrue(InstanceFingerprint.isValidUuidCode(first));
        assertTrue(InstanceFingerprint.isValidUuidCode(second));
        assertNotEquals(first, second, "随机兜底必须避免碰撞");
    }
}