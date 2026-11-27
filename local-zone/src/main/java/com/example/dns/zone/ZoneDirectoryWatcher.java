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

package com.example.dns.zone;

import java.io.IOException;
import java.nio.file.ClosedWatchServiceException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Zone 目录热更新监听：后台单守护线程阻塞在 {@link WatchService#take()}。
 *
 * <p>阻塞只发生在 {@code dns-zone-watcher} 线程，查询热路径不涉及任何文件 IO。
 * 文件事件做 300ms 去抖（编辑器保存常触发多次 MODIFY），随后回调
 * {@link ReloadableZoneManager#reload()}，由管理器构建新快照并原子替换。</p>
 *
 * <p>只监听两层结构（{@code zones/} 与 {@code zones/<view>/}）；新创建的视图目录
 * 会在下一次事件后补注册。目录被删除时停止监听，恢复需重启或重新
 * {@link ReloadableZoneManager#startWatching()}。</p>
 */
final class ZoneDirectoryWatcher implements AutoCloseable {

    private static final long DEBOUNCE_MS = 300;
    private static final long MAX_DEBOUNCE_MS = 2_000;

    private final Path root;
    private final Runnable onChanged;
    private final Set<Path> registered = new HashSet<>();

    private volatile boolean running;
    private volatile WatchService watchService;
    private volatile Thread thread;

    ZoneDirectoryWatcher(Path root, Runnable onChanged) {
        this.root = root;
        this.onChanged = onChanged;
    }

    /** 启动监听线程；重复调用幂等。 */
    void start() {
        if (running) {
            return;
        }
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        running = true;
        Thread worker = new Thread(this::loop, "dns-zone-watcher");
        worker.setDaemon(true);
        thread = worker;
        worker.start();
    }

    boolean watching() {
        return running;
    }

    @Override
    public void close() {
        running = false;
        WatchService service = watchService;
        if (service != null) {
            try {
                service.close();
            } catch (IOException ignored) {
            }
        }
        Thread worker = thread;
        thread = null;
        if (worker != null) {
            worker.interrupt();
            try {
                worker.join(2_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void loop() {
        try (WatchService service = FileSystems.getDefault().newWatchService()) {
            watchService = service;
            registerAll(service);
            while (running) {
                WatchKey key;
                try {
                    key = service.take();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (ClosedWatchServiceException e) {
                    break;
                }
                boolean relevant = false;
                for (WatchEvent<?> event : key.pollEvents()) {
                    if (event.kind() == StandardWatchEventKinds.OVERFLOW) {
                        relevant = true;
                        continue;
                    }
                    Object context = event.context();
                    if (context instanceof Path path
                            && isRelevant(path, event.kind())) {
                        relevant = true;
                    }
                }
                key.reset();
                if (!relevant || !running) {
                    continue;
                }
                debounce(service);
                registerAll(service);
                try {
                    onChanged.run();
                } catch (RuntimeException e) {
                    System.err.println("[WARN] Zone 热更新回调失败: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.err.println("[WARN] Zone 目录监听失败: " + e.getMessage());
        } finally {
            running = false;
            watchService = null;
        }
    }

    private static boolean isRelevant(Path path, WatchEvent.Kind<?> kind) {
        if (kind == StandardWatchEventKinds.ENTRY_CREATE) {
            // 可能是新建视图目录或新 zone 文件
            return true;
        }
        String name = path.getFileName() == null
                ? "" : path.getFileName().toString().toLowerCase(Locale.ROOT);
        return name.endsWith(".zone");
    }

    private void registerAll(WatchService service) {
        register(service, root);
        try (Stream<Path> stream = Files.list(root)) {
            for (Path child : stream.toList()) {
                if (Files.isDirectory(child, LinkOption.NOFOLLOW_LINKS)) {
                    register(service, child);
                }
            }
        } catch (IOException e) {
            // 根目录被删除/无权限：下一次事件或重启后恢复
        }
    }

    private void register(WatchService service, Path directory) {
        Path normalized = directory.toAbsolutePath().normalize();
        if (!registered.add(normalized)) {
            return;
        }
        try {
            directory.register(service, StandardWatchEventKinds.ENTRY_CREATE,
                    StandardWatchEventKinds.ENTRY_MODIFY, StandardWatchEventKinds.ENTRY_DELETE);
        } catch (IOException | ClosedWatchServiceException e) {
            registered.remove(normalized);
        }
    }

    private void debounce(WatchService service) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(MAX_DEBOUNCE_MS);
        try {
            while (System.nanoTime() < deadline) {
                WatchKey key = service.poll(DEBOUNCE_MS, TimeUnit.MILLISECONDS);
                if (key == null) {
                    return;
                }
                key.reset();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ClosedWatchServiceException e) {
            // 关闭时正常退出
        }
    }
}