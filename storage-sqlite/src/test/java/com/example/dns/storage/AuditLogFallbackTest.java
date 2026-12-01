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

package com.example.dns.storage;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 审计降级落盘与后台捞取端到端测试（等保绝对底线，MiMO 红队 P0 修复回归）：
 * <ol>
 *   <li>小容量 VIP 队列（8）灌入 3000 条（远超队列容量）：
 *       降级文件 {@code audit_fallback.log} 必须兜底，{@code record} 全部返回 true、
 *       {@code droppedCount} 恒为 0——审计条目绝不允许丢弃；</li>
 *   <li>系统恢复（队列有空闲）后，后台捞取自动把降级文件内容重新投递进 SQLite
 *       并清空文件；3000 条全部落库且内容完整（details 逐一比对，无丢失无重复）；</li>
 *   <li>字段内特殊字符（{@code |}、{@code \}、换行、回车、中文/emoji）经降级文件
 *       往返后必须原样保留（转义状态机正确性）。</li>
 * </ol>
 */
class AuditLogFallbackTest {

    @TempDir
    Path tempDir;

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    @DisplayName("3000 条灌入 8 容量队列：零丢弃、降级文件兜底、恢复后全部捞回落库")
    void overflowFallsBackToFileThenSalvagesBackToSqlite() throws Exception {
        Path fallback = tempDir.resolve("audit_fallback.log");
        int total = 3000;
        try (SqliteStorage storage = SqliteStorage.open(tempDir.resolve("yiandns.db"));
             AuditLogService service = new AuditLogService(storage, new AuditLogDao(),
                     8, null, fallback)) {

            for (int i = 0; i < total; i++) {
                assertTrue(service.record("stress-user", "198.51.100.9", "LOAD_TEST",
                                "auth", "detail-" + i),
                        "队列满必须由降级文件兜底，绝不允许丢弃（第 " + i + " 条）");
            }
            assertEquals(0, service.droppedCount(),
                    "降级通道启用时绝不允许出现丢弃（dropped 必须为 0）");
            assertTrue(service.fallbackCount() > 0,
                    "3000 条灌入 8 容量队列必须发生降级落盘");

            // 等待后台捞取收敛：全部落库 + 降级文件清空
            long deadline = System.currentTimeMillis() + 60_000L;
            int recovered = 0;
            while (System.currentTimeMillis() < deadline) {
                recovered = service.recent(total).size();
                if (recovered >= total && Files.size(fallback) == 0) {
                    break;
                }
                Thread.sleep(100);
            }
            assertEquals(total, recovered,
                    "60 秒内 3000 条必须全部捞回落库（实际 " + recovered + "）");
            assertEquals(0, Files.size(fallback), "恢复后降级文件必须被清空");

            // 内容完整性：details 集合与灌入序列逐一比对（无丢失、无重复）
            List<AuditLogRecord> rows = service.recent(total);
            Set<String> details = rows.stream()
                    .map(AuditLogRecord::details)
                    .collect(Collectors.toSet());
            assertEquals(total, details.size(), "details 不得重复");
            for (int i = 0; i < total; i++) {
                assertTrue(details.contains("detail-" + i), "缺少条目 detail-" + i);
            }
            assertTrue(rows.stream().allMatch(r ->
                            "LOAD_TEST".equals(r.action())
                                    && "198.51.100.9".equals(r.clientIp())
                                    && "stress-user".equals(r.username())),
                    "action/clientIp/username 必须与灌入内容一致");

            System.out.println("[等保修复-UT] 3000 条灌入 8 容量队列：dropped=0、降级落盘 "
                    + service.fallbackCount() + " 条、全部捞回落库、降级文件已清空");
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("特殊字符经降级文件往返后原样保留（转义状态机正确性）")
    void fallbackLineEscapingRoundTripsSpecialCharacters() throws Exception {
        Path fallback = tempDir.resolve("audit_fallback.log");
        String[] specials = {
                "含竖线|分隔符",
                "含反斜杠\\和换行\n下一行",
                "回车\r混合|全部\\特殊\n字符",
                "中文与 emoji 🔐"
        };
        // 预写真实降级格式（含转义序列）的行：模拟此前降级落盘的产物。
        // 转义规则与 AuditLogService.escapeField 一致：\ → \\，| → \p，\n → \n（字面），\r → \r（字面）
        StringBuilder content = new StringBuilder();
        for (int i = 0; i < specials.length; i++) {
            String escaped = specials[i]
                    .replace("\\", "\\\\")
                    .replace("|", "\\p")
                    .replace("\n", "\\n")
                    .replace("\r", "\\r");
            content.append(1_700_000_000_000L + i).append("|esc-user|203.0.113.9")
                    .append("|ESCAPE_TEST|auth|").append(escaped).append('\n');
        }
        Files.writeString(fallback, content.toString(), StandardCharsets.UTF_8);

        // service 打开后 worker 在队列空闲时自动捞取该文件落库（无需灌入触发）
        try (SqliteStorage storage = SqliteStorage.open(tempDir.resolve("yiandns.db"));
             AuditLogService service = new AuditLogService(storage, new AuditLogDao(),
                     8, null, fallback)) {

            long deadline = System.currentTimeMillis() + 20_000L;
            List<AuditLogRecord> matched = List.of();
            Predicate<List<AuditLogRecord>> complete = rows ->
                    rows.stream().map(AuditLogRecord::details).collect(Collectors.toSet()).size()
                            == specials.length;
            while (System.currentTimeMillis() < deadline) {
                matched = service.recent(100).stream()
                        .filter(r -> "ESCAPE_TEST".equals(r.action()))
                        .toList();
                if (complete.test(matched)) {
                    break;
                }
                Thread.sleep(100);
            }
            Set<String> expected = new HashSet<>(List.of(specials));
            Set<String> actual = matched.stream()
                    .map(AuditLogRecord::details)
                    .collect(Collectors.toSet());
            assertEquals(expected, actual,
                    "特殊字符必须经降级文件往返后原样保留，实际: " + actual);
            if (Files.exists(fallback)) {
                assertEquals(0, Files.size(fallback), "捞取完成后降级文件必须清空");
            }
        }
    }
}