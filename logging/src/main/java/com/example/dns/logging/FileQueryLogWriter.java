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
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

public final class FileQueryLogWriter implements QueryLogWriter {

    private static final QueryLogEntry SHUTDOWN = new QueryLogEntry(0, "", "", "", "", false, false, "", 0);

    private final BlockingQueue<QueryLogEntry> queue = new LinkedBlockingQueue<>(65_536);
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final Thread worker;
    private final Path logFile;

    public FileQueryLogWriter(Path logFile) throws IOException {
        this.logFile = logFile;
        Path parent = logFile.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        this.worker = new Thread(this::drainLoop, "querylog-writer");
        this.worker.setDaemon(true);
        this.worker.start();
    }

    @Override
    public void append(QueryLogEntry entry) {
        if (running.get()) {
            queue.offer(entry);
        }
    }

    @Override
    public void flush() {
    }

    @Override
    public void close() throws IOException {
        running.set(false);
        queue.offer(SHUTDOWN);
        try {
            worker.join(2_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void drainLoop() {
        try (BufferedWriter writer = Files.newBufferedWriter(logFile, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            while (running.get() || !queue.isEmpty()) {
                QueryLogEntry entry = queue.take();
                if (entry == SHUTDOWN) {
                    break;
                }
                writer.write(format(entry));
                writer.newLine();
            }
        } catch (IOException | InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private String format(QueryLogEntry e) {
        return e.timestampEpochMs() + "\t" + e.clientAddress() + "\t" + e.qname() + "\t"
                + e.qtype() + "\t" + e.rcode() + "\t" + e.blocked() + "\t"
                + e.fromCache() + "\t" + e.upstream() + "\t" + e.elapsedMs();
    }
}