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

package com.example.dns.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 密码哈希工具与「明文→哈希自动迁移」测试：
 * <ol>
 *   <li>{@link PasswordHasher} 格式 / 校验 / hashOrKeep 防二次哈希；</li>
 *   <li>启动期检测明文并自动迁移为哈希、写回 config.yaml、文件无明文残留、幂等。</li>
 * </ol>
 */
class AdminPasswordMigrationTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("PBKDF2 哈希格式、常数时间校验与 hashOrKeep 防二次哈希")
    void passwordHasherFormatAndVerify() {
        String hash = PasswordHasher.hash("S3cret-Pass!");
        assertTrue(hash.startsWith("pbkdf2$120000$"), "哈希应为 pbkdf2$120000$salt$hash 格式");
        assertTrue(PasswordHasher.isHash(hash));
        assertTrue(PasswordHasher.matches("S3cret-Pass!", hash));
        assertFalse(PasswordHasher.matches("wrong", hash));
        assertFalse(PasswordHasher.matches("S3cret-Pass!", "admin"), "明文不匹配哈希存储");

        // hashOrKeep：明文 → 哈希；哈希 → 原样（防二次哈希）
        assertTrue(PasswordHasher.isHash(PasswordHasher.hashOrKeep("plaintext")),
                "明文经 hashOrKeep 应转为哈希");
        String kept = PasswordHasher.hashOrKeep(hash);
        assertEquals(hash, kept, "已哈希值必须原样返回，不得二次哈希");
        assertTrue(PasswordHasher.isHash(kept));
        assertFalse(PasswordHasher.isHash("admin"));
        assertFalse(PasswordHasher.isHash(null));
    }

    @Test
    @DisplayName("启动期明文密码自动迁移为哈希并写回 config.yaml（含文件无明文、幂等）")
    void plaintextMigratesToHashAndPersists() throws Exception {
        Path yaml = tempDir.resolve("config.yaml");
        Files.copy(Path.of("config.example.yaml"), yaml, StandardCopyOption.REPLACE_EXISTING);

        DnsConfigManager manager = DnsConfigManager.fromFiles(yaml);
        manager.persistTo(yaml);
        manager.load();

        String before = manager.current().web().adminPassword();
        assertFalse(PasswordHasher.isHash(before), "迁移前应为明文");
        assertEquals("admin", before);

        assertTrue(manager.migrateAdminPassword(), "明文应触发迁移");

        String after = manager.current().web().adminPassword();
        assertTrue(PasswordHasher.isHash(after), "迁移后内存应为哈希");
        assertTrue(PasswordHasher.matches("admin", after), "原明文密码应仍可登录");

        String fileContent = Files.readString(yaml);
        assertTrue(fileContent.contains("pbkdf2$"), "配置文件必须写回哈希");
        assertFalse(fileContent.contains("adminPassword: admin"),
                "配置文件不得残留明文 adminPassword，实际内容含: "
                        + (fileContent.contains("adminPassword") ? "adminPassword 行" : "无"));

        // 幂等：再次迁移不再触发（已是哈希）
        assertFalse(manager.migrateAdminPassword(), "迁移必须幂等");
    }
}