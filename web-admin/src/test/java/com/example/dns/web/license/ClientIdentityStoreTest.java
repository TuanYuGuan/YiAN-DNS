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
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 匿名客户端标识测试：{@code <dataDir>/client-id.txt} 首次生成 UUID 并落盘、
 * 跨实例复用、空白裁剪、空/超长内容重建、数据目录不可写时降级为内存 UUID 不抛异常。
 */
public class ClientIdentityStoreTest {

    private static final String FILE_NAME = "client-id.txt";

    @TempDir
    Path tempDir;

    // Test scenario: 首次使用（目录与文件均不存在）生成标准 UUID 并写入 client-id.txt
    @Test
    void createsAndPersistsUuidWhenFileMissing() throws Exception {
        Path dataDir = tempDir.resolve("data");

        ClientIdentityStore store = new ClientIdentityStore(dataDir);
        String id = store.clientId();

        assertFalse(id.isBlank(), "首次应生成非空标识");
        assertEquals(36, id.length(), "UUID 字符串长度应为 36");
        assertEquals(id, UUID.fromString(id).toString(), "必须是标准 UUID 字符串");
        Path file = dataDir.resolve(FILE_NAME);
        assertTrue(Files.isRegularFile(file), "首次使用必须落盘 client-id.txt");
        assertEquals(id, Files.readString(file, StandardCharsets.UTF_8),
                "落盘内容应与内存标识一致");
    }

    // Test scenario: 跨实例（模拟重启）读回同一个 ID，不重新生成
    @Test
    void reusesPersistedIdAcrossInstances() throws Exception {
        Path dataDir = tempDir.resolve("data");
        String first = new ClientIdentityStore(dataDir).clientId();

        ClientIdentityStore reloaded = new ClientIdentityStore(dataDir);

        assertEquals(first, reloaded.clientId(), "重启后必须复用同一匿名标识");
        assertEquals(first, Files.readString(dataDir.resolve(FILE_NAME), StandardCharsets.UTF_8));
    }

    // Test scenario: 已有文件内容带首尾空白时裁剪后使用且不回写
    @Test
    void trimsWhitespaceFromExistingFile() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Files.createDirectories(dataDir);
        Files.writeString(dataDir.resolve(FILE_NAME), "  fixed-client-id-12345\n",
                StandardCharsets.UTF_8);

        ClientIdentityStore store = new ClientIdentityStore(dataDir);

        assertEquals("fixed-client-id-12345", store.clientId());
        assertEquals("  fixed-client-id-12345\n",
                Files.readString(dataDir.resolve(FILE_NAME), StandardCharsets.UTF_8),
                "合法内容不应被改写");
    }

    // Test scenario: 恰好 64 字符（上限边界）的内容被视为合法并原样复用
    @Test
    void keepsIdWithMaxAllowedLength() throws Exception {
        Path dataDir = tempDir.resolve("data");
        String boundaryId = "a".repeat(64);
        Files.createDirectories(dataDir);
        Files.writeString(dataDir.resolve(FILE_NAME), boundaryId, StandardCharsets.UTF_8);

        assertEquals(boundaryId, new ClientIdentityStore(dataDir).clientId());
    }

    // Test scenario: 文件内容为空白时重新生成 UUID 并覆盖原文件
    @Test
    void rebuildsWhenFileIsBlank() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Files.createDirectories(dataDir);
        Path file = dataDir.resolve(FILE_NAME);
        Files.writeString(file, "   \n", StandardCharsets.UTF_8);

        String id = new ClientIdentityStore(dataDir).clientId();

        assertEquals(36, id.length());
        assertEquals(id, UUID.fromString(id).toString());
        assertEquals(id, Files.readString(file, StandardCharsets.UTF_8),
                "重建后必须覆盖为新的 UUID");
    }

    // Test scenario: 文件内容超过 64 字符时判定损坏并重建
    @Test
    void rebuildsWhenFileExceedsMaxLength() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Files.createDirectories(dataDir);
        Path file = dataDir.resolve(FILE_NAME);
        Files.writeString(file, "a".repeat(65), StandardCharsets.UTF_8);

        String id = new ClientIdentityStore(dataDir).clientId();

        assertEquals(36, id.length(), "超长内容应被替换为 UUID");
        assertEquals(id, Files.readString(file, StandardCharsets.UTF_8));
    }

    // Test scenario: 数据目录无法创建（同名普通文件占位）时优雅降级——返回可用 UUID 且不抛异常
    @Test
    void returnsUsableUuidWhenDataDirCannotBeCreated() throws Exception {
        Path occupied = tempDir.resolve("occupied");
        Files.writeString(occupied, "not-a-directory", StandardCharsets.UTF_8);

        ClientIdentityStore store = new ClientIdentityStore(occupied);
        String id = store.clientId();

        assertEquals(36, id.length());
        assertEquals(id, UUID.fromString(id).toString());
        assertFalse(Files.exists(occupied.resolve(FILE_NAME)),
                "目录不可写时不得产生 client-id.txt");
        assertEquals(id, store.clientId(), "同一实例内标识必须稳定");
    }

    // Test scenario: 数据目录可写但为相对路径时仍落在解析后的绝对路径下
    @Test
    void resolvesRelativeDataDirAgainstWorkingDirectory() throws Exception {
        Path dataDir = tempDir.resolve("nested/data");

        String id = new ClientIdentityStore(dataDir).clientId();

        assertEquals(id, Files.readString(dataDir.resolve(FILE_NAME), StandardCharsets.UTF_8));
        assertTrue(dataDir.toFile().getAbsolutePath().startsWith(tempDir.toAbsolutePath().toString()),
                "数据目录应位于临时根目录下");
    }
}