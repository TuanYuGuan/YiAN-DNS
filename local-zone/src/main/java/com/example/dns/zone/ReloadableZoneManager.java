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
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

/**
 * {@link ZoneManager} 默认实现：扫描 {@code <dataDir>/zones}，构建不可变快照并 volatile 替换。
 *
 * <p>目录结构：</p>
 * <pre>
 * data/zones/
 *   default/*.zone                基线视图
 *   v4_192.168.1.0_24/*.zone      网段视图（同名 zone 覆盖 default）
 *   v6_2001_db8__32/*.zone        IPv6 网段视图
 * </pre>
 *
 * <p>热路径零锁：{@link #snapshot()} 只读 volatile；重载串行化使用 {@link ReentrantLock}，
 * 只作用于加载线程，查询线程永远不会等待。新快照构建失败时保留旧快照。</p>
 */
public final class ReloadableZoneManager implements ZoneManager {

    private static final String ZONE_SUFFIX = ".zone";
    private static final int MAX_WARNING_LINES = 50;

    private final Path zonesDir;
    private final ZoneFileParser parser = new ZoneFileParser();
    private final ReentrantLock reloadLock = new ReentrantLock();

    private volatile ZoneSnapshot snapshot = ZoneSnapshot.empty();
    private volatile ZoneDirectoryWatcher watcher;
    private volatile boolean closed;

    /**
     * @param zonesDir Zone 根目录（通常为 {@code <dataDir>/zones}），不可为 null
     */
    public ReloadableZoneManager(Path zonesDir) {
        this.zonesDir = Objects.requireNonNull(zonesDir, "zonesDir").toAbsolutePath().normalize();
    }

    @Override
    public void reload() {
        if (closed) {
            return;
        }
        reloadLock.lock();
        try {
            LoadResult result = load();
            this.snapshot = result.snapshot();
            printSummary(result);
        } catch (RuntimeException e) {
            System.err.println("[WARN] 本地 Zone 重载失败，保留旧快照: " + e.getMessage());
        } finally {
            reloadLock.unlock();
        }
    }

    @Override
    public ZoneSnapshot snapshot() {
        return snapshot;
    }

    @Override
    public Path zonesDirectory() {
        return zonesDir;
    }

    @Override
    public boolean watching() {
        ZoneDirectoryWatcher current = watcher;
        return current != null && current.watching();
    }

    @Override
    public void startWatching() {
        if (closed || watcher != null) {
            return;
        }
        if (!Files.isDirectory(zonesDir, LinkOption.NOFOLLOW_LINKS)) {
            System.out.println("[ZONE] 目录不存在，未启动热更新: " + zonesDir);
            return;
        }
        ZoneDirectoryWatcher created = new ZoneDirectoryWatcher(zonesDir, this::reload);
        watcher = created;
        created.start();
    }

    @Override
    public void close() {
        closed = true;
        ZoneDirectoryWatcher current = watcher;
        watcher = null;
        if (current != null) {
            current.close();
        }
    }

    private LoadResult load() {
        long startNanos = System.nanoTime();
        List<String> warnings = new ArrayList<>();
        if (!Files.isDirectory(zonesDir, LinkOption.NOFOLLOW_LINKS)) {
            warnings.add("目录不存在: " + zonesDir);
            return new LoadResult(ZoneSnapshot.empty(), warnings, 0);
        }
        List<Path> viewDirs;
        try (Stream<Path> stream = Files.list(zonesDir)) {
            viewDirs = stream.filter(path -> Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            warnings.add("扫描目录失败: " + e.getMessage());
            return new LoadResult(ZoneSnapshot.empty(), warnings, 0);
        }

        ZoneView defaultView = null;
        List<ZoneView> networkViews = new ArrayList<>();
        for (Path viewDir : viewDirs) {
            String dirName = viewDir.getFileName().toString();
            if (ViewDirectoryName.DEFAULT.equalsIgnoreCase(dirName)) {
                defaultView = buildView(viewDir, ViewDirectoryName.DEFAULT, null, warnings);
                continue;
            }
            CidrBlock cidr = ViewDirectoryName.parse(dirName);
            if (cidr == null) {
                warnings.add("忽略非网段目录: " + dirName
                        + "（应为 default 或 v4_<cidr> / v6_<cidr>）");
                continue;
            }
            ZoneView networkView = buildView(viewDir, dirName, cidr, warnings);
            if (networkView.zoneCount() > 0) {
                networkViews.add(networkView);
            } else {
                // 无 .zone 的网段目录不进入快照/status；目录保留，供后续导入/新建 Zone
                warnings.add("视图 " + dirName + " 无 .zone 文件，已忽略（目录保留）");
            }
        }
        if (defaultView == null) {
            defaultView = ZoneView.empty(ViewDirectoryName.DEFAULT, null);
        }
        int zones = defaultView.zoneCount();
        int records = defaultView.recordCount();
        for (ZoneView view : networkViews) {
            zones += view.zoneCount();
            records += view.recordCount();
        }
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        ZoneSnapshot next = new ZoneSnapshot(defaultView, networkViews, zones, records,
                System.currentTimeMillis());
        return new LoadResult(next, warnings, elapsedMs);
    }

    private ZoneView buildView(Path viewDir, String name, CidrBlock cidr,
                               List<String> warnings) {
        List<Path> files;
        try (Stream<Path> stream = Files.list(viewDir)) {
            files = stream.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                    .filter(path -> path.getFileName().toString()
                            .toLowerCase(Locale.ROOT).endsWith(ZONE_SUFFIX))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            warnings.add("视图 " + name + " 扫描失败: " + e.getMessage());
            return ZoneView.empty(name, cidr);
        }
        List<ParsedZoneFile> parsed = new ArrayList<>(files.size());
        for (Path file : files) {
            ParsedZoneFile result = parser.parse(file);
            for (String problem : result.problems()) {
                warnings.add(file.getFileName() + ": " + problem);
            }
            if (!result.usable()) {
                warnings.add(file.getFileName() + ": 无有效记录，已跳过");
                continue;
            }
            parsed.add(result);
        }
        return ZoneView.build(name, cidr, parsed, warnings);
    }

    private void printSummary(LoadResult result) {
        ZoneSnapshot current = result.snapshot();
        if (current.zoneCount() == 0) {
            System.out.println("[ZONE] 未加载到任何本地区（" + zonesDir + "）");
        } else {
            System.out.println("[ZONE] 已加载 " + current.zoneCount() + " 个区 / "
                    + current.recordCount() + " 条记录 / " + current.viewCount()
                    + " 个视图，耗时 " + result.elapsedMs() + " ms");
            for (ZoneView view : current.networkViews()) {
                System.out.println("[ZONE]   视图 " + view.name()
                        + (view.cidr() == null ? "" : " -> " + view.cidr())
                        + "：" + view.zoneCount() + " 个区 / "
                        + view.recordCount() + " 条记录");
            }
        }
        int printed = 0;
        for (String warning : result.warnings()) {
            if (printed >= MAX_WARNING_LINES) {
                System.err.println("[WARN] 本地 Zone 告警过多，其余 "
                        + (result.warnings().size() - printed) + " 条已省略");
                break;
            }
            System.err.println("[WARN] 本地 Zone: " + warning);
            printed++;
        }
    }

    private record LoadResult(ZoneSnapshot snapshot, List<String> warnings, long elapsedMs) {
    }
}