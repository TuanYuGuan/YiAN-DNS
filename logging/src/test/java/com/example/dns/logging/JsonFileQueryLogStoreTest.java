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

package com.example.dns.logging;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonFileQueryLogStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void appendsJsonLineWithAllFields() throws IOException {
        try (JsonFileQueryLogStore store = new JsonFileQueryLogStore(tempDir, 168, ZoneOffset.UTC)) {
            store.append(new QueryLogEntry(1_730_000_000_000L, "192.168.1.2", "ads.example.com", "A",
                    "NXDOMAIN", true, false, "", 3, "||ads.example.com^"));
            store.flush();
        }
        List<String> lines = Files.readAllLines(tempDir.resolve("querylog-20241027.jsonl"));
        assertEquals(1, lines.size());
        String line = lines.get(0);
        assertTrue(line.contains("\"qname\":\"ads.example.com\""));
        assertTrue(line.contains("\"blocked\":true"));
        assertTrue(line.contains("\"rule\":\"||ads.example.com^\""));
        assertTrue(line.contains("\"elapsed\":3"));
    }

    @Test
    void escapesSpecialCharacters() {
        String line = JsonFileQueryLogStore.toJsonLine(new QueryLogEntry(1L, "ip\"x\\y", "q\nname",
                "A", "NOERROR", false, false, "", 0, ""));
        assertTrue(line.contains("ip\\\"x\\\\y"));
        assertTrue(line.contains("q\\nname"));
    }

    @Test
    void purgesExpiredFilesOnStartup() throws IOException {
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        Path expired = tempDir.resolve(JsonFileQueryLogStore.fileName(today.minusDays(10)));
        Path kept = tempDir.resolve(JsonFileQueryLogStore.fileName(today.minusDays(2)));
        Files.writeString(expired, "old\n");
        Files.writeString(kept, "recent\n");
        try (JsonFileQueryLogStore ignored = new JsonFileQueryLogStore(tempDir, 168, ZoneOffset.UTC)) {
        }
        assertFalse(Files.exists(expired));
        assertTrue(Files.exists(kept));
    }

    @Test
    void purgesByHourGranularityRetention() throws IOException {
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        Path expired = tempDir.resolve(JsonFileQueryLogStore.fileName(today.minusDays(2)));
        Path kept = tempDir.resolve(JsonFileQueryLogStore.fileName(today));
        Files.writeString(expired, "old\n");
        Files.writeString(kept, "recent\n");
        try (JsonFileQueryLogStore ignored = new JsonFileQueryLogStore(tempDir, 24, ZoneOffset.UTC)) {
        }
        assertFalse(Files.exists(expired), "保留 24 小时时 2 天前的文件应删除");
        assertTrue(Files.exists(kept));
    }

    @Test
    void purgeRemovesExpiredFilesAtRuntime() throws IOException {
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        try (JsonFileQueryLogStore store = new JsonFileQueryLogStore(tempDir, 24, ZoneOffset.UTC)) {
            Path expired = tempDir.resolve(JsonFileQueryLogStore.fileName(today.minusDays(10)));
            Files.writeString(expired, "old\n");
            assertTrue(Files.exists(expired), "构造后新出现的文件启动 purge 不会处理");
            store.purge();
            assertFalse(Files.exists(expired), "手动 purge 应删除过期文件");
        }
    }

    @Test
    void rotatesAcrossDays() throws IOException {
        try (JsonFileQueryLogStore store = new JsonFileQueryLogStore(tempDir, 168, ZoneOffset.UTC)) {
            store.append(new QueryLogEntry(1_730_000_000_000L, "c", "a.com", "A", "NOERROR",
                    false, false, "", 1, ""));
            store.append(new QueryLogEntry(1_729_900_000_000L, "c", "b.com", "A", "NOERROR",
                    false, false, "", 1, ""));
            store.flush();
        }
        assertTrue(Files.exists(tempDir.resolve("querylog-20241027.jsonl")));
        assertTrue(Files.exists(tempDir.resolve("querylog-20241025.jsonl")));
    }
}