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

import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.FilterRuleGroup;
import com.example.dns.filter.rule.RuleGroupType;
import com.example.dns.web.http.JsonSupport;
import com.example.dns.web.rulesource.TxtRuleParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * API 源列表管理器：按 API Key 拉取的官方列表 + 本地开关/缓存/热替换。
 *
 * <p><b>开关语义</b>（用户约定）：</p>
 * <ul>
 *   <li>开：版本一致优先用本地缓存；版本变化或首次开启则经 {@link Downloader}
 *       下载 → 流式解析 → 编译子树 → 触发引擎旁路重建；</li>
 *   <li>关：立即从过滤器移除该源子树（规则不再生效），磁盘缓存保留；
 *       再次开启优先复用缓存。</li>
 * </ul>
 *
 * <p><b>持久化</b>：{@code api-catalog.json}（最近一次目录快照，供 401/离线展示）、
 * {@code api-enabled.tsv}（启用集合）、{@code cache-api/<id>.rules}（规则缓存）。</p>
 *
 * <p><b>线程安全</b>：状态表为并发 Map，编译/持久化在 {@code lock} 内串行；
 * 查询线程通过 volatile {@link #compiledGroups()} 无锁读快照。</p>
 */
public final class ApiRuleSourceManager implements AutoCloseable {

    /** 下载抽象：生产为安全下载器（SSRF 校验 + 禁重定向 + 10MB），测试可注入假实现。 */
    @FunctionalInterface
    public interface Downloader {
        void download(String url, String apiKey, Path target) throws IOException, InterruptedException;
    }

    private static final String CACHE_DIR = "cache-api";
    private static final String ENABLED_FILE = "api-enabled.tsv";
    private static final String CATALOG_FILE = "api-catalog.json";
    private static final String STATUS_LOADED = "LOADED";
    private static final String STATUS_NOT_LOADED = "NOT_LOADED";
    private static final String STATUS_ERROR = "ERROR";

    private static final class SourceState {
        volatile boolean enabled;
        volatile List<FilterRule> rules = List.of();
        volatile FilterRuleGroup group;
        volatile String status = STATUS_NOT_LOADED;
        volatile String lastError = "";
        volatile int ruleCount;
    }

    private final Path dir;
    private final Path cacheDir;
    private final Path enabledFile;
    private final Path catalogFile;
    private final Downloader downloader;
    private final Map<String, CatalogSource> catalog = new ConcurrentHashMap<>();
    private final Map<String, SourceState> states = new ConcurrentHashMap<>();
    private final Object lock = new Object();

    private volatile List<FilterRuleGroup> compiledGroups = List.of();
    private volatile Runnable changeListener;
    private volatile boolean closed;

    private ApiRuleSourceManager(Path dir, Downloader downloader) {
        this.dir = dir.toAbsolutePath();
        this.cacheDir = this.dir.resolve(CACHE_DIR);
        this.enabledFile = this.dir.resolve(ENABLED_FILE);
        this.catalogFile = this.dir.resolve(CATALOG_FILE);
        this.downloader = downloader;
        try {
            Files.createDirectories(cacheDir);
        } catch (IOException e) {
            throw new IllegalStateException("创建 API 源缓存目录失败: " + cacheDir, e);
        }
    }

    /** 启动装配：读取目录快照/启用集合，预编译缓存（重启后已加载规则立即可用）。 */
    public static ApiRuleSourceManager open(Path rulesDir, Downloader downloader) {
        ApiRuleSourceManager manager = new ApiRuleSourceManager(rulesDir, downloader);
        manager.loadCatalog();
        manager.loadEnabledAndCaches();
        manager.rebuildLocked();
        return manager;
    }

    // ===== 目录 =====

    /** 用最新目录替换内存快照并持久化（保留未在目录中的旧状态缓存）。 */
    public void refreshCatalog(List<CatalogSource> fresh) {
        synchronized (lock) {
            catalog.clear();
            if (fresh != null) {
                for (CatalogSource source : fresh) {
                    if (source.id() != null && !source.id().isBlank()) {
                        catalog.put(source.id(), source);
                    }
                }
            }
            persistCatalogLocked();
        }
    }

    /** 目录中是否存在该源。 */
    public boolean hasSource(String sourceId) {
        return catalog.containsKey(sourceId);
    }

    // ===== 列表视图 =====

    /** 目录行视图（按 id 排序），叠加本地开关与加载状态。 */
    public List<ApiSourceView> views() {
        List<ApiSourceView> out = new ArrayList<>();
        List<CatalogSource> ordered = new ArrayList<>(catalog.values());
        ordered.sort(Comparator.comparing(CatalogSource::id));
        for (CatalogSource meta : ordered) {
            SourceState state = states.get(meta.id());
            boolean loaded = state != null && state.group != null;
            out.add(new ApiSourceView(
                    meta.id(),
                    meta.name(),
                    meta.listType(),
                    state != null && loaded ? state.ruleCount : meta.ruleCount(),
                    meta.version(),
                    meta.updatedAt(),
                    state != null && state.enabled,
                    loaded ? STATUS_LOADED : (state != null ? state.status : STATUS_NOT_LOADED),
                    state == null ? "" : state.lastError));
        }
        return List.copyOf(out);
    }

    // ===== 开关 =====

    /**
     * 开启并加载源：缓存版本一致直接复用；否则下载 → 解析 → 编译 → 持久化 → 热替换。
     *
     * @param sourceId 目录中的源标识
     * @param apiKey   当前绑定的 API Key（下载鉴权）
     * @throws IllegalArgumentException 源不存在
     * @throws IllegalStateException    未配置 API Key / 已关闭
     * @throws IOException              下载或解析失败
     */
    public void enable(String sourceId, String apiKey) throws IOException, InterruptedException {
        CatalogSource meta = catalog.get(sourceId);
        if (meta == null) {
            throw new IllegalArgumentException("规则源不存在: " + sourceId);
        }
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException("未配置 API Key，无法加载官方源");
        }
        if (closed) {
            throw new IllegalStateException("规则源管理器已关闭");
        }
        Path cache = cacheDir.resolve(sourceId + ".rules");
        Path metaFile = cacheDir.resolve(sourceId + ".meta.json");
        boolean cacheUsable = Files.isRegularFile(cache) && versionMatches(metaFile, meta.version());
        try {
            if (!cacheUsable) {
                Path temp = cacheDir.resolve(sourceId + ".rules.tmp");
                try {
                    downloader.download(meta.downloadUrl(), apiKey, temp);
                    List<FilterRule> parsed = TxtRuleParser.parseFile(temp, "api:" + sourceId);
                    moveAtomic(temp, cache);
                    writeMeta(metaFile, meta, parsed.size());
                } catch (IOException | RuntimeException e) {
                    deleteQuietly(temp);
                    recordError(sourceId, e.getMessage());
                    throw e;
                }
            }
            List<FilterRule> rules = TxtRuleParser.parseFile(cache, "api:" + sourceId);
            FilterRuleGroup group = buildGroup(meta, rules);
            synchronized (lock) {
                SourceState state = state(sourceId);
                state.enabled = true;
                state.rules = rules;
                state.group = group;
                state.ruleCount = rules.size();
                state.status = STATUS_LOADED;
                state.lastError = "";
                persistEnabledLocked();
                rebuildLocked();
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw e;
        }
        notifyChanged();
    }

    /**
     * 关闭源：立即移除已编译子树（规则即刻失效），磁盘缓存保留。
     *
     * @param sourceId 源标识
     * @throws IllegalArgumentException 源不存在
     */
    public void disable(String sourceId) {
        if (!catalog.containsKey(sourceId) && !states.containsKey(sourceId)) {
            throw new IllegalArgumentException("规则源不存在: " + sourceId);
        }
        synchronized (lock) {
            SourceState state = state(sourceId);
            state.enabled = false;
            state.group = null;
            state.status = STATUS_NOT_LOADED;
            persistEnabledLocked();
            rebuildLocked();
        }
        notifyChanged();
    }

    // ===== 引擎侧 =====

    /** 引擎装配读取的子树快照（volatile，内容不可变，查询期无锁）。 */
    public List<FilterRuleGroup> compiledGroups() {
        return compiledGroups;
    }

    /** 引擎重建钩子（下载/开关完成后触发旁路重建）。 */
    public void onChange(Runnable listener) {
        this.changeListener = listener;
    }

    private void notifyChanged() {
        Runnable listener = changeListener;
        if (listener == null) {
            return;
        }
        try {
            listener.run();
        } catch (RuntimeException e) {
            System.err.println("[WARN] API 源变更回调失败: " + e.getMessage());
        }
    }

    @Override
    public void close() {
        closed = true;
    }

    // ===== 内部 =====

    private SourceState state(String sourceId) {
        return states.computeIfAbsent(sourceId, k -> new SourceState());
    }

    private FilterRuleGroup buildGroup(CatalogSource meta, List<FilterRule> rules) {
        RuleGroupType type = "WHITE".equalsIgnoreCase(meta.listType())
                ? RuleGroupType.ALLOWLIST : RuleGroupType.BLOCKLIST;
        return FilterRuleGroup.builder("api-" + meta.id())
                .name(meta.name())
                .type(type)
                .origin(com.example.dns.filter.rule.RuleOrigin.CLOUD)
                .priority(-1)
                .addRules(rules)
                .build();
    }

    private void rebuildLocked() {
        List<FilterRuleGroup> next = new ArrayList<>();
        List<String> ids = new ArrayList<>(catalog.keySet());
        ids.sort(Comparator.naturalOrder());
        for (String id : ids) {
            SourceState state = states.get(id);
            if (state != null && state.enabled && state.group != null
                    && state.group.ruleCount() > 0) {
                next.add(state.group);
            }
        }
        compiledGroups = List.copyOf(next);
    }

    private void recordError(String sourceId, String message) {
        synchronized (lock) {
            SourceState state = state(sourceId);
            state.status = STATUS_ERROR;
            state.lastError = message == null ? "加载失败" : message;
            state.enabled = false;
            state.group = null;
            persistEnabledLocked();
            rebuildLocked();
        }
        notifyChanged();
    }

    private boolean versionMatches(Path metaFile, String version) {
        if (!Files.isRegularFile(metaFile)) {
            return false;
        }
        try {
            JsonNode root = JsonSupport.MAPPER.readTree(
                    Files.readString(metaFile, StandardCharsets.UTF_8));
            return root != null && version != null && version.equals(root.path("version").asText(""));
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private void writeMeta(Path metaFile, CatalogSource meta, int parsedRuleCount) throws IOException {
        ObjectNode node = JsonSupport.MAPPER.createObjectNode();
        node.put("id", meta.id());
        node.put("version", meta.version());
        node.put("ruleCount", parsedRuleCount);
        node.put("listType", meta.listType());
        node.put("updatedAt", meta.updatedAt());
        writeAtomic(metaFile, JsonSupport.MAPPER.writeValueAsString(node));
    }

    private void loadCatalog() {
        if (!Files.isRegularFile(catalogFile)) {
            return;
        }
        try {
            JsonNode root = JsonSupport.MAPPER.readTree(
                    Files.readString(catalogFile, StandardCharsets.UTF_8));
            JsonNode array = root.path("sources");
            if (array.isArray()) {
                for (JsonNode node : array) {
                    CatalogSource source = new CatalogSource(
                            node.path("id").asText(""),
                            node.path("name").asText(""),
                            node.path("description").asText(""),
                            node.path("requiredTier").asText("FREE"),
                            node.path("listType").asText("BLACK"),
                            node.path("ruleCount").asInt(0),
                            node.path("version").asText(""),
                            node.path("updatedAt").asText(""),
                            node.path("downloadUrl").asText(""));
                    if (!source.id().isBlank()) {
                        catalog.put(source.id(), source);
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] 读取 API 源目录快照失败: " + e.getMessage());
        }
    }

    private void loadEnabledAndCaches() {
        Set<String> enabled = readEnabled();
        for (String id : catalog.keySet()) {
            SourceState state = state(id);
            state.enabled = enabled.contains(id);
            if (!state.enabled) {
                state.status = STATUS_NOT_LOADED;
                continue;
            }
            Path cache = cacheDir.resolve(id + ".rules");
            if (!Files.isRegularFile(cache)) {
                state.status = STATUS_NOT_LOADED;
                continue;
            }
            try {
                List<FilterRule> rules = TxtRuleParser.parseFile(cache, "api:" + id);
                state.rules = rules;
                state.ruleCount = rules.size();
                state.group = rules.isEmpty() ? null : buildGroup(catalog.get(id), rules);
                state.status = STATUS_LOADED;
            } catch (IOException e) {
                state.status = STATUS_ERROR;
                state.lastError = e.getMessage();
            }
        }
    }

    private Set<String> readEnabled() {
        Set<String> enabled = new LinkedHashSet<>();
        if (!Files.isRegularFile(enabledFile)) {
            return enabled;
        }
        try {
            for (String line : Files.readAllLines(enabledFile, StandardCharsets.UTF_8)) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    enabled.add(trimmed);
                }
            }
        } catch (IOException e) {
            System.err.println("[WARN] 读取 API 源启用状态失败: " + e.getMessage());
        }
        return enabled;
    }

    private void persistEnabledLocked() {
        List<String> enabledIds = new ArrayList<>();
        for (Map.Entry<String, SourceState> entry : states.entrySet()) {
            if (entry.getValue().enabled) {
                enabledIds.add(entry.getKey());
            }
        }
        enabledIds.sort(Comparator.naturalOrder());
        StringBuilder sb = new StringBuilder();
        for (String id : enabledIds) {
            sb.append(id).append('\n');
        }
        writeAtomic(enabledFile, sb.toString());
    }

    private void persistCatalogLocked() {
        ObjectNode root = JsonSupport.MAPPER.createObjectNode();
        ArrayNode array = root.putArray("sources");
        List<CatalogSource> ordered = new ArrayList<>(catalog.values());
        ordered.sort(Comparator.comparing(CatalogSource::id));
        for (CatalogSource source : ordered) {
            ObjectNode node = array.addObject();
            node.put("id", source.id());
            node.put("name", source.name());
            node.put("description", source.description());
            node.put("requiredTier", source.requiredTier());
            node.put("listType", source.listType());
            node.put("ruleCount", source.ruleCount());
            node.put("version", source.version());
            node.put("updatedAt", source.updatedAt());
            node.put("downloadUrl", source.downloadUrl());
        }
        writeAtomic(catalogFile, root.toString());
    }

    private static void writeAtomic(Path target, String content) {
        try {
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path temp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            moveAtomic(temp, target);
        } catch (IOException e) {
            System.err.println("[WARN] API 源状态写入失败: " + target + " - " + e.getMessage());
        }
    }

    private static void moveAtomic(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // 清理失败不影响主流程
        }
    }
}