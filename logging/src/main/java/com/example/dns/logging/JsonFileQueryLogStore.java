package com.example.dns.logging;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.stream.Stream;

/**
 * JSON Lines 文件存储：按天轮转 querylog-yyyyMMdd.jsonl，启动时清理超过保留天数的旧文件。
 * 单条日志一行 JSON，字段稳定：ts/client/qname/qtype/rcode/blocked/cached/upstream/elapsed/rule。
 * 由 QueryLogService 写线程独占调用，无需加锁。
 */
public final class JsonFileQueryLogStore implements QueryLogStore {

    private final Path directory;
    private final int retentionDays;
    private final ZoneId zoneId;
    private BufferedWriter writer;
    private LocalDate writerDate;

    public JsonFileQueryLogStore(Path directory, int retentionDays) throws IOException {
        this(directory, retentionDays, ZoneId.systemDefault());
    }

    public JsonFileQueryLogStore(Path directory, int retentionDays, ZoneId zoneId) throws IOException {
        this.directory = directory.toAbsolutePath();
        this.retentionDays = retentionDays <= 0 ? 7 : retentionDays;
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

    public Path directory() {
        return directory;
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

    private void purgeExpired() throws IOException {
        if (!Files.isDirectory(directory)) {
            return;
        }
        LocalDate cutoff = LocalDate.now(zoneId).minusDays(retentionDays);
        try (Stream<Path> files = Files.list(directory)) {
            files.filter(p -> p.getFileName().toString().startsWith("querylog-")
                            && p.getFileName().toString().endsWith(".jsonl"))
                    .forEach(p -> {
                        LocalDate day = parseDay(p.getFileName().toString());
                        if (day != null && day.isBefore(cutoff)) {
                            try {
                                Files.deleteIfExists(p);
                            } catch (IOException ignored) {
                            }
                        }
                    });
        }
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