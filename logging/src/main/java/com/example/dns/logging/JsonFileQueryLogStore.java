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

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.stream.Stream;

/**
 * JSON Lines 文件存储：按天轮转 querylog-yyyyMMdd.jsonl，启动时清理超过保留时长（小时）的旧文件，
 * 运行期由写线程周期调用 {@link #purge()} 清理。
 * 单条日志一行 JSON，字段稳定：ts/client/qname/qtype/rcode/blocked/cached/upstream/elapsed/rule。
 * 由 QueryLogService 写线程独占调用，append/flush/close 需加锁，purge 由写线程调用。
 */
public final class JsonFileQueryLogStore implements QueryLogStore {

    private static final int DEFAULT_RETENTION_HOURS = 168;

    private final Path directory;
    private final int retentionHours;
    private final ZoneId zoneId;
    private BufferedWriter writer;
    private LocalDate writerDate;

    /** 保留时长按小时计（如 168 = 7 天）。 */
    public JsonFileQueryLogStore(Path directory, int retentionHours) throws IOException {
        this(directory, retentionHours, ZoneId.systemDefault());
    }

    public JsonFileQueryLogStore(Path directory, int retentionHours, ZoneId zoneId) throws IOException {
        this.directory = directory.toAbsolutePath();
        this.retentionHours = retentionHours <= 0 ? DEFAULT_RETENTION_HOURS : retentionHours;
        this.zoneId = zoneId;
        Files.createDirectories(this.directory);
        purgeExpired();
    }

    @Override
    public synchronized void append(QueryLogEntry entry) throws IOException {
        LocalDate day = LocalDate.ofInstant(
                java.time.Instant.ofEpochMilli(entry.timestampEpochMs()), zoneId);
        if (writer == null || !day.equals(writerDate)) {
            rotate(day);
        }
        writer.write(toJsonLine(entry));
        writer.newLine();
    }

    @Override
    public synchronized void flush() throws IOException {
        if (writer != null) {
            writer.flush();
        }
    }

    @Override
    public synchronized void close() throws IOException {
        if (writer != null) {
            writer.flush();
            writer.close();
            writer = null;
        }
    }

    @Override
    public synchronized void purge() throws IOException {
        purgeExpired();
    }

    /** 关闭当前写入句柄并删除目录下全部 querylog-*.jsonl；后续 append 会自动重新创建文件。 */
    @Override
    public synchronized void clear() throws IOException {
        if (writer != null) {
            writer.flush();
            writer.close();
            writer = null;
            writerDate = null;
        }
        if (!Files.isDirectory(directory)) {
            return;
        }
        try (Stream<Path> files = Files.list(directory)) {
            files.filter(p -> p.getFileName().toString().startsWith("querylog-")
                            && p.getFileName().toString().endsWith(".jsonl"))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        }
    }

    public Path directory() {
        return directory;
    }

    public int retentionHours() {
        return retentionHours;
    }

    public Path fileFor(LocalDate day) {
        return directory.resolve(fileName(day));
    }

    static String fileName(LocalDate day) {
        return "querylog-" + day.toString().replace("-", "") + ".jsonl";
    }

    private void rotate(LocalDate day) throws IOException {
        if (writer != null) {
            writer.flush();
            writer.close();
        }
        Path file = directory.resolve(fileName(day));
        writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        writerDate = day;
    }

    /** 删除"整个文件时间范围都早于 now - retentionHours"的日文件（文件按天粒度，保守保留跨线文件）。 */
    private void purgeExpired() throws IOException {
        if (!Files.isDirectory(directory)) {
            return;
        }
        Instant cutoff = Instant.now().minusSeconds(retentionHours * 3600L);
        try (Stream<Path> files = Files.list(directory)) {
            files.filter(p -> p.getFileName().toString().startsWith("querylog-")
                            && p.getFileName().toString().endsWith(".jsonl"))
                    .forEach(p -> {
                        LocalDate day = parseDay(p.getFileName().toString());
                        if (day != null && dayEnd(day).isBefore(cutoff)) {
                            try {
                                Files.deleteIfExists(p);
                            } catch (IOException ignored) {
                            }
                        }
                    });
        }
    }

    /** 文件覆盖 [day 00:00, day+1 00:00)，整个文件早于 cutoff 当且仅当次日零点早于 cutoff。 */
    private Instant dayEnd(LocalDate day) {
        return day.plusDays(1).atStartOfDay(zoneId).toInstant();
    }

    private static LocalDate parseDay(String name) {
        int start = "querylog-".length();
        int end = name.length() - ".jsonl".length();
        if (end - start != 8) {
            return null;
        }
        try {
            return LocalDate.parse(name.substring(start, end).substring(0, 4) + "-"
                    + name.substring(start, end).substring(4, 6) + "-"
                    + name.substring(start, end).substring(6, 8));
        } catch (RuntimeException e) {
            return null;
        }
    }

    static String toJsonLine(QueryLogEntry e) {
        StringBuilder sb = new StringBuilder(160);
        sb.append("{\"ts\":").append(e.timestampEpochMs())
                .append(",\"client\":\"").append(escape(e.clientAddress()))
                .append("\",\"qname\":\"").append(escape(e.qname()))
                .append("\",\"qtype\":\"").append(escape(e.qtype()))
                .append("\",\"rcode\":\"").append(escape(e.rcode()))
                .append("\",\"blocked\":").append(e.blocked())
                .append(",\"cached\":").append(e.fromCache())
                .append(",\"upstream\":\"").append(escape(e.upstream()))
                .append("\",\"elapsed\":").append(e.elapsedMs())
                .append(",\"rule\":\"").append(escape(e.matchedRule()))
                .append("\",\"protocol\":\"").append(escape(e.protocol()))
                .append("\",\"answers\":\"").append(escape(e.answers()))
                .append("\"}");
        return sb.toString();
    }

    private static String escape(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }
}