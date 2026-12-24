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

package com.example.dns.web;

import com.example.dns.filter.parse.RewriteValidator;
import com.example.dns.filter.parse.RuleParser;
import com.example.dns.filter.remote.RemoteRuleSource;
import com.example.dns.filter.remote.RuleDownloader;
import com.example.dns.filter.remote.RuleFormat;
import com.example.dns.filter.rule.FilterRule;
import com.example.dns.filter.rule.RewriteCycleDetector;

import com.example.dns.web.dto.RuleResponse;
import com.example.dns.web.dto.RuleSourceDto;
import com.example.dns.web.dto.RuleSourceItem;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 动态规则服务：本地文本规则、严格重写规则、远程 HTTP(S) 规则源与定时刷新。
 *
 * <p>所有规则列表在变更时复制为不可变快照；Web 线程只做解析/持久化，
 * 引擎重建通过 {@link #onChange(Runnable)} 交给网关的旁路线程完成，
 * 查询线程始终读取旧快照，不会被规则加载阻塞。</p>
 */
public final class RuleService implements AutoCloseable {

    public static final String GROUP_BLOCKLIST = "blocklist";
    public static final String GROUP_ALLOWLIST = "allowlist";
    public static final String GROUP_REWRITE = "rewrite";
    public static final String GROUP_CUSTOM = "custom";

    private static final int DEFAULT_INTERVAL_SECONDS = 3600;

    /** 供引擎构建读取的不可变规则快照（本地 + 远程合并后）。 */
    public record Snapshot(List<FilterRule> blockRules, List<FilterRule> allowRules,
                           List<FilterRule> rewriteRules) {
        public Snapshot {
            blockRules = List.copyOf(blockRules);
            allowRules = List.copyOf(allowRules);
            rewriteRules = List.copyOf(rewriteRules);
        }
    }

    private enum Group {
        BLOCKLIST(GROUP_BLOCKLIST),
        ALLOWLIST(GROUP_ALLOWLIST),
        REWRITE(GROUP_REWRITE),
        CUSTOM(GROUP_CUSTOM);

        private final String text;

        Group(String text) {
            this.text = text;
        }

        static Group parse(String raw) {
            String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
            return switch (value) {
                case GROUP_ALLOWLIST, "allow", "white" -> ALLOWLIST;
                case GROUP_REWRITE, "rewrites" -> REWRITE;
                case GROUP_CUSTOM, "customs" -> CUSTOM;
                default -> BLOCKLIST;
            };
        }
    }

    private static final class RemoteState {
        private final RemoteRuleSource source;
        private final AtomicBoolean downloading = new AtomicBoolean();
        private volatile List<FilterRule> rules = List.of();
        private volatile String status = "pending";
        private volatile String lastError = "";
        private volatile long lastSuccessEpochMs;
        private volatile ScheduledFuture<?> future;

        private RemoteState(RemoteRuleSource source) {
            this.source = source;
        }
    }

    private final Path rulesFile;
    private final Path sourcesFile;
    private final Path cacheDir;
    private final RuleDownloader downloader;
    private final ScheduledExecutorService scheduler;
    private final Map<Group, List<FilterRule>> localRules = new EnumMap<>(Group.class);
    private final Map<String, RemoteState> remoteStates = new LinkedHashMap<>();
    private final Object mutationLock = new Object();
    private volatile Runnable changeListener;
    private volatile boolean closed;

    public RuleService(Path rulesFile) throws IOException {
        this(rulesFile,
                rulesFile.resolveSibling(rulesFile.getFileName() + ".sources"),
                rulesFile.resolveSibling("remote-rules"),
                new RuleDownloader());
    }

    public RuleService(Path rulesFile, Path sourcesFile, Path cacheDir,
                       RuleDownloader downloader) throws IOException {
        this.rulesFile = rulesFile.toAbsolutePath();
        this.sourcesFile = sourcesFile.toAbsolutePath();
        this.cacheDir = cacheDir.toAbsolutePath();
        this.downloader = downloader;
        Path parent = this.rulesFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.createDirectories(this.cacheDir);
        this.scheduler = Executors.newScheduledThreadPool(1, runnable -> {
            Thread thread = new Thread(runnable, "rule-source-refresh");
            thread.setDaemon(true);
            return thread;
        });
        for (Group group : Group.values()) {
            localRules.put(group, List.of());
        }
        loadLocalRules();
        loadRemoteSources();
        loadRemoteCaches();
        for (RemoteState state : remoteStates.values()) {
            schedule(state);
        }
    }

    // ===== 规则文本 =====

    public RuleResponse add(String content, String group) {
        Group target = Group.parse(group);
        List<FilterRule> parsed = parseForGroup(content, target);
        if (parsed.isEmpty()) {
            return failure(target, target == Group.REWRITE
                    ? rewriteRejectionReason(content) : "规则解析失败：无有效规则行");
        }
        synchronized (mutationLock) {
            List<FilterRule> existing = localRules.get(target);
            List<FilterRule> candidate = new ArrayList<>(existing);
            List<String> warnings = new ArrayList<>();
            List<FilterRule> accepted = new ArrayList<>();
            if (target == Group.REWRITE) {
                RewriteCycleDetector.SanitizeResult sanitized = RewriteCycleDetector.sanitize(parsed);
                warnings.addAll(sanitized.warnings());
                Set<String> keys = new LinkedHashSet<>();
                for (FilterRule rule : existing) {
                    keys.add(rule.dedupKey());
                }
                List<FilterRule> added = new ArrayList<>();
                for (FilterRule rule : sanitized.rules()) {
                    if (keys.add(rule.dedupKey())) {
                        added.add(rule);
                    }
                }
                if (added.isEmpty()) {
                    return failure(target, warnings.isEmpty()
                            ? "重写规则已存在，无需重复添加"
                            : "重写规则被拒绝: " + String.join("; ", warnings));
                }
                List<FilterRule> next = new ArrayList<>(existing);
                next.addAll(added);
                RewriteCycleDetector.SanitizeResult combined = RewriteCycleDetector.sanitize(next);
                if (combined.rules().size() < existing.size()) {
                    return failure(target, "新增重写规则会导致 CNAME 环路，已整体拒绝: "
                            + String.join("; ", warnings));
                }
                candidate.addAll(added);
                accepted.addAll(added);
            } else {
                Set<String> keys = new LinkedHashSet<>();
                for (FilterRule rule : existing) {
                    keys.add(rule.dedupKey());
                }
                for (FilterRule rule : parsed) {
                    if (keys.add(rule.dedupKey())) {
                        accepted.add(rule);
                        candidate.add(rule);
                    }
                }
            }
            if (accepted.isEmpty()) {
                return failure(target, warnings.isEmpty()
                        ? "规则已存在，无需重复添加"
                        : "规则被拒绝: " + String.join("; ", warnings));
            }
            localRules.put(target, List.copyOf(candidate));
            persistLocalRules();
            notifyChanged();
            return success(target, accepted.size(),
                    warnings.isEmpty() ? "规则已生效" : "规则已生效（" + String.join("; ", warnings) + "）");
        }
    }

    /** 重写组解析为空时提取同域自指的具体拒绝原因；其余仍沿用既有泛化文案。 */
    private static String rewriteRejectionReason(String content) {
        if (content == null || content.isBlank()) {
            return "规则解析失败：无有效规则行";
        }
        for (String line : content.split("\\R")) {
            String[] tokens = line.trim().split("\\s+");
            if (tokens.length != 2 || RewriteValidator.isIpLiteral(tokens[0])) {
                continue;
            }
            try {
                String source = RewriteValidator.validateSource(tokens[0]);
                RewriteValidator.parseTarget(source, tokens[1]);
            } catch (IllegalArgumentException e) {
                String message = e.getMessage();
                if (message != null && message.contains("通配符源的目标不能指向同域或其子域名")) {
                    return message;
                }
            }
        }
        return "规则解析失败：无有效规则行";
    }

    /** 用新文本整体替换某个组（用于编辑/删除后的全量保存）。 */
    public RuleResponse replace(String content, String group) {
        Group target = Group.parse(group);
        List<FilterRule> parsed = parseForGroup(content, target);
        List<String> warnings = new ArrayList<>();
        if (target == Group.REWRITE) {
            RewriteCycleDetector.SanitizeResult sanitized = RewriteCycleDetector.sanitize(parsed);
            parsed = sanitized.rules();
            warnings.addAll(sanitized.warnings());
        } else {
            parsed = deduplicate(parsed);
        }
        synchronized (mutationLock) {
            if (parsed.isEmpty() && !isBlank(content)) {
                return failure(target, target == Group.REWRITE
                        ? rewriteRejectionReason(content) : "规则解析失败：无有效规则行");
            }
            localRules.put(target, List.copyOf(parsed));
            persistLocalRules();
            notifyChanged();
            return success(target, parsed.size(),
                    warnings.isEmpty() ? "规则已替换并生效"
                            : "规则已替换（" + String.join("; ", warnings) + "）");
        }
    }

    public List<FilterRule> blockRules() {
        return snapshot().blockRules();
    }

    public List<FilterRule> allowRules() {
        return snapshot().allowRules();
    }

    public List<FilterRule> rewriteRules() {
        return snapshot().rewriteRules();
    }

    /** 本地 + 远程规则的不可变合并快照，供引擎构建读取。 */
    public Snapshot snapshot() {
        synchronized (mutationLock) {
            List<FilterRule> block = new ArrayList<>(
                    merge(localRules.get(Group.BLOCKLIST), Group.BLOCKLIST));
            List<FilterRule> allow = new ArrayList<>(
                    merge(localRules.get(Group.ALLOWLIST), Group.ALLOWLIST));
            List<FilterRule> rewrite = new ArrayList<>(
                    merge(localRules.get(Group.REWRITE), Group.REWRITE));
            // 自定义列表是混合规则：@@ → 白名单，带目标 → 重写，其余 → 黑名单
            for (FilterRule rule : localRules.get(Group.CUSTOM)) {
                if (rule.exception()) {
                    allow.add(rule);
                } else if (rule.rewriteTarget() != null && !rule.rewriteTarget().isBlank()) {
                    rewrite.add(rule);
                } else {
                    block.add(rule);
                }
            }
            return new Snapshot(deduplicate(block), deduplicate(allow), deduplicate(rewrite));
        }
    }

    /** 返回某个列表的本地规则原文，供前端编辑器加载。 */
    public String localText(String group) {
        Group target = Group.parse(group);
        synchronized (mutationLock) {
            StringBuilder sb = new StringBuilder();
            for (FilterRule rule : localRules.get(target)) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(rule.raw());
            }
            return sb.toString();
        }
    }

    public int localRuleCount(String group) {
        synchronized (mutationLock) {
            return localRules.get(Group.parse(group)).size();
        }
    }

    public Path rulesFile() {
        return rulesFile;
    }

    public void onChange(Runnable listener) {
        this.changeListener = listener;
    }

    // ===== 远程源 =====

    public RuleSourceDto addSource(String url, String group,
                                    Integer intervalSeconds, Boolean enabled) {
        return addSource(null, url, group, intervalSeconds, enabled);
    }

    public RuleSourceDto addSource(String name, String url, String group,
                                   Integer intervalSeconds, Boolean enabled) {
        synchronized (mutationLock) {
            String normalizedGroup = RemoteRuleSource.normalizeGroup(group);
            int interval = intervalSeconds == null ? DEFAULT_INTERVAL_SECONDS : intervalSeconds;
            String id = sourceId(url, normalizedGroup);
            RemoteRuleSource source = new RemoteRuleSource(id, name, url, normalizedGroup,
                    interval, enabled == null || enabled);
            RemoteState existing = remoteStates.get(id);
            if (existing != null) {
                return toDto(existing);
            }
            RemoteState state = new RemoteState(source);
            remoteStates.put(id, state);
            persistRemoteSources();
            schedule(state);
            return toDto(state);
        }
    }

    public List<RuleSourceDto> sources() {
        synchronized (mutationLock) {
            List<RuleSourceDto> result = new ArrayList<>(remoteStates.size());
            for (RemoteState state : remoteStates.values()) {
                result.add(toDto(state));
            }
            return List.copyOf(result);
        }
    }

    public boolean removeSource(String id) {
        synchronized (mutationLock) {
            RemoteState state = remoteStates.remove(id);
            if (state == null) {
                return false;
            }
            ScheduledFuture<?> future = state.future;
            if (future != null) {
                future.cancel(false);
            }
            deleteQuietly(cacheFile(id));
            persistRemoteSources();
            notifyChanged();
            return true;
        }
    }

    public int refreshSource(String id) {
        synchronized (mutationLock) {
            if (id == null || id.isBlank()) {
                int count = 0;
                for (RemoteState state : remoteStates.values()) {
                    triggerDownload(state, true);
                    count++;
                }
                return count;
            }
            RemoteState state = remoteStates.get(id);
            if (state == null) {
                return 0;
            }
            triggerDownload(state, true);
            return 1;
        }
    }

    /** 手动刷新某个列表组下的全部远程源（自动更新关闭时也可手动更新）。 */
    public int refreshGroup(String group) {
        String raw = group == null ? "" : group.trim().toLowerCase(Locale.ROOT);
        if (GROUP_CUSTOM.equals(raw)) {
            return 0;
        }
        String normalized = RemoteRuleSource.normalizeGroup(raw);
        synchronized (mutationLock) {
            int count = 0;
            for (RemoteState state : remoteStates.values()) {
                if (state.source.group().equals(normalized)) {
                    triggerDownload(state, true);
                    count++;
                }
            }
            return count;
        }
    }

    public List<RuleSourceDto> sourcesForGroup(String group) {
        String raw = group == null ? "" : group.trim().toLowerCase(Locale.ROOT);
        if (GROUP_CUSTOM.equals(raw)) {
            return List.of();
        }
        String normalized = RemoteRuleSource.normalizeGroup(raw);
        synchronized (mutationLock) {
            List<RuleSourceDto> result = new ArrayList<>();
            for (RemoteState state : remoteStates.values()) {
                if (state.source.group().equals(normalized)) {
                    result.add(toDto(state));
                }
            }
            return List.copyOf(result);
        }
    }

    /**
     * 用前端提交的 URL 集合同步某个列表组的上游源：
     * 新增缺失源、更新已有源间隔/启用状态、删除被移除的源，并保留已有下载缓存。
     */
    public List<RuleSourceDto> saveSources(String group, List<String> urls,
                                           int intervalSeconds, boolean enabled) {
        List<RuleSourceItem> items = new ArrayList<>();
        if (urls != null) {
            for (String url : urls) {
                if (url != null && !url.isBlank()) {
                    items.add(new RuleSourceItem(null, url));
                }
            }
        }
        return saveSourceItems(group, items, intervalSeconds, enabled);
    }

    /**
     * 按 list 维度同步上游列表项（名称 + URL）：新增、改间隔/启用/名称、删除。
     */
    public List<RuleSourceDto> saveSourceItems(String group, List<RuleSourceItem> items,
                                               int intervalSeconds, boolean enabled) {
        String normalized = RemoteRuleSource.normalizeGroup(group);
        if (GROUP_CUSTOM.equals(normalized)) {
            throw new IllegalArgumentException("自定义列表不支持远程上游地址");
        }
        int interval = Math.max(RemoteRuleSource.MIN_INTERVAL_SECONDS, intervalSeconds);
        LinkedHashMap<String, RemoteRuleSource> desired = new LinkedHashMap<>();
        if (items != null) {
            for (RuleSourceItem item : items) {
                if (item == null || item.url() == null || item.url().isBlank()) {
                    continue;
                }
                String url = item.url().trim();
                String id = sourceId(url, normalized);
                desired.put(id, new RemoteRuleSource(id, item.name(), url, normalized,
                        interval, enabled));
            }
        }
        synchronized (mutationLock) {
            boolean removedAny = false;
            for (Map.Entry<String, RemoteState> entry : new LinkedHashMap<>(remoteStates).entrySet()) {
                if (!entry.getValue().source.group().equals(normalized)
                        || desired.containsKey(entry.getKey())) {
                    continue;
                }
                RemoteState removed = remoteStates.remove(entry.getKey());
                if (removed != null && removed.future != null) {
                    removed.future.cancel(false);
                }
                deleteQuietly(cacheFile(entry.getKey()));
                removedAny = true;
            }
            for (RemoteRuleSource source : desired.values()) {
                RemoteState existing = remoteStates.get(source.id());
                if (existing != null && sameSource(existing.source, source)) {
                    continue;
                }
                if (existing != null && existing.future != null) {
                    existing.future.cancel(false);
                }
                RemoteState state = new RemoteState(source);
                if (existing != null) {
                    state.rules = existing.rules;
                    state.status = existing.status;
                    state.lastError = existing.lastError;
                    state.lastSuccessEpochMs = existing.lastSuccessEpochMs;
                }
                remoteStates.put(source.id(), state);
                schedule(state);
            }
            persistRemoteSources();
            if (removedAny) {
                notifyChanged();
            }
            List<RuleSourceDto> result = new ArrayList<>();
            for (RemoteState state : remoteStates.values()) {
                if (state.source.group().equals(normalized)) {
                    result.add(toDto(state));
                }
            }
            return List.copyOf(result);
        }
    }

    private static boolean sameSource(RemoteRuleSource left, RemoteRuleSource right) {
        return left.name().equals(right.name())
                && left.url().equals(right.url())
                && left.group().equals(right.group())
                && left.intervalSeconds() == right.intervalSeconds()
                && left.enabled() == right.enabled();
    }

    private void schedule(RemoteState state) {
        if (!state.source.enabled()) {
            state.status = "paused";
            return;
        }
        long interval = Math.max(RemoteRuleSource.MIN_INTERVAL_SECONDS,
                state.source.intervalSeconds());
        state.future = scheduler.scheduleWithFixedDelay(
                () -> triggerDownload(state, false), 0, interval, TimeUnit.SECONDS);
    }

    private void triggerDownload(RemoteState state, boolean manual) {
        if (closed || (!manual && !state.source.enabled())
                || !state.downloading.compareAndSet(false, true)) {
            return;
        }
        state.status = "downloading";
        downloader.fetch(state.source).whenComplete((result, error) -> {
            try {
                if (error != null) {
                    applyDownloadFailure(state, error.getMessage());
                } else {
                    applyDownload(state, result);
                }
            } finally {
                state.downloading.set(false);
            }
        });
    }

    private void applyDownload(RemoteState state, RuleDownloader.DownloadResult result) {
        if (result == null || !result.success()) {
            applyDownloadFailure(state, result == null ? "下载结果为空" : result.error());
            return;
        }
        List<FilterRule> parsed = parseForGroup(result.content(),
                Group.parse(state.source.group()));
        List<String> warnings = new ArrayList<>();
        if (Group.parse(state.source.group()) == Group.REWRITE) {
            RewriteCycleDetector.SanitizeResult sanitized = RewriteCycleDetector.sanitize(parsed);
            parsed = sanitized.rules();
            warnings.addAll(sanitized.warnings());
        } else {
            parsed = deduplicate(parsed);
        }
        synchronized (mutationLock) {
            if (remoteStates.get(state.source.id()) != state) {
                return;
            }
            state.rules = List.copyOf(parsed);
            state.status = "ok";
            state.lastError = warnings.isEmpty() ? "" : String.join("; ", warnings);
            state.lastSuccessEpochMs = System.currentTimeMillis();
            writeCache(state.source.id(), result.content());
            System.out.println("[INFO] 远程规则源已加载: " + state.source.url()
                    + " 格式=" + result.format() + " 规则=" + parsed.size());
            notifyChanged();
        }
    }

    private void applyDownloadFailure(RemoteState state, String error) {
        state.status = "error";
        state.lastError = error == null ? "下载失败" : error;
    }

    private void loadRemoteSources() {
        if (!Files.exists(sourcesFile)) {
            return;
        }
        try {
            for (String line : Files.readAllLines(sourcesFile, StandardCharsets.UTF_8)) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\\t", -1);
                if (parts.length < 5) {
                    continue;
                }
                try {
                    RemoteRuleSource source;
                    if (parts.length >= 6) {
                        int interval = Integer.parseInt(parts[4].trim());
                        boolean enabled = Boolean.parseBoolean(parts[5].trim());
                        source = new RemoteRuleSource(parts[0].trim(), parts[1].trim(),
                                parts[2].trim(), parts[3].trim(), interval, enabled);
                    } else {
                        int interval = Integer.parseInt(parts[3].trim());
                        boolean enabled = Boolean.parseBoolean(parts[4].trim());
                        source = new RemoteRuleSource(parts[0].trim(), parts[1].trim(),
                                parts[2].trim(), interval, enabled);
                    }
                    RemoteState state = new RemoteState(source);
                    remoteStates.put(source.id(), state);

                } catch (RuntimeException e) {
                    System.err.println("[WARN] 跳过非法远程规则源配置: " + trimmed + " - "
                            + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.err.println("[WARN] 读取远程规则源配置失败: " + e.getMessage());
        }
    }

    private void loadRemoteCaches() {
        for (RemoteState state : remoteStates.values()) {
            Path cache = cacheFile(state.source.id());
            if (!Files.exists(cache)) {
                continue;
            }
            try {
                String content = Files.readString(cache, StandardCharsets.UTF_8);
                List<FilterRule> parsed = parseForGroup(content,
                        Group.parse(state.source.group()));
                if (Group.parse(state.source.group()) == Group.REWRITE) {
                    parsed = RewriteCycleDetector.sanitize(parsed).rules();
                }
                state.rules = List.copyOf(parsed);
                state.status = "cached";
            } catch (IOException e) {
                System.err.println("[WARN] 读取远程规则缓存失败: " + cache + " - " + e.getMessage());
            }
        }
    }

    private List<FilterRule> merge(List<FilterRule> local, Group group) {
        Map<String, FilterRule> merged = new LinkedHashMap<>();
        for (FilterRule rule : local) {
            merged.putIfAbsent(rule.dedupKey(), rule);
        }
        for (RemoteState state : remoteStates.values()) {
            if (Group.parse(state.source.group()) != group) {
                continue;
            }
            for (FilterRule rule : state.rules) {
                merged.putIfAbsent(rule.dedupKey(), rule);
            }
        }
        return List.copyOf(merged.values());
    }

    private List<FilterRule> parseForGroup(String content, Group group) {
        if (content == null || content.isBlank()) {
            return List.of();
        }
        List<FilterRule> parsed = RuleParser.parseList(content, "web-api");
        if (group != Group.REWRITE) {
            return parsed;
        }
        List<FilterRule> result = new ArrayList<>();
        for (FilterRule rule : parsed) {
            try {
                result.add(RewriteValidator.validateRule(rule));
            } catch (IllegalArgumentException ignored) {
                // 非法重写在组构建/清洗阶段统一告警并丢弃
            }
        }
        return List.copyOf(result);
    }

    private RuleResponse success(Group group, int added, String message) {
        synchronized (mutationLock) {
            return new RuleResponse(true, group.text, added,
                    localRules.get(Group.BLOCKLIST).size(),
                    localRules.get(Group.ALLOWLIST).size(),
                    localRules.get(Group.REWRITE).size(),
                    localRules.get(Group.CUSTOM).size(), message);
        }
    }

    private RuleResponse failure(Group group, String message) {
        synchronized (mutationLock) {
            return new RuleResponse(false, group.text, 0,
                    localRules.get(Group.BLOCKLIST).size(),
                    localRules.get(Group.ALLOWLIST).size(),
                    localRules.get(Group.REWRITE).size(),
                    localRules.get(Group.CUSTOM).size(), message);
        }
    }

    private static List<FilterRule> deduplicate(Collection<FilterRule> rules) {
        Map<String, FilterRule> unique = new LinkedHashMap<>();
        for (FilterRule rule : rules) {
            unique.putIfAbsent(rule.dedupKey(), rule);
        }
        return List.copyOf(unique.values());
    }

    private void notifyChanged() {
        Runnable listener = changeListener;
        if (listener == null) {
            return;
        }
        try {
            listener.run();
        } catch (RuntimeException e) {
            System.err.println("[WARN] 规则变更回调失败: " + e.getMessage());
        }
    }

    // ===== 持久化 =====

    private void loadLocalRules() {
        if (!Files.exists(rulesFile)) {
            return;
        }
        try {
            for (String line : Files.readAllLines(rulesFile, StandardCharsets.UTF_8)) {
                loadLine(line);
            }
        } catch (IOException e) {
            System.err.println("[WARN] 读取本地规则文件失败: " + e.getMessage());
        }
    }

    private void loadLine(String line) {
        String trimmed = line == null ? "" : line.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return;
        }
        int sep = trimmed.indexOf('|');
        if (sep <= 0) {
            return;
        }
        Group group = Group.parse(trimmed.substring(0, sep));
        String ruleText = trimmed.substring(sep + 1);
        List<FilterRule> parsed = parseForGroup(ruleText, group);
        if (group == Group.REWRITE) {
            parsed = RewriteCycleDetector.sanitize(parsed).rules();
        }
        List<FilterRule> existing = new ArrayList<>(localRules.get(group));
        Set<String> keys = new LinkedHashSet<>();
        for (FilterRule rule : existing) {
            keys.add(rule.dedupKey());
        }
        for (FilterRule rule : parsed) {
            if (keys.add(rule.dedupKey())) {
                existing.add(rule);
            }
        }
        localRules.put(group, List.copyOf(existing));
    }

    private void persistLocalRules() {
        synchronized (mutationLock) {
            StringBuilder sb = new StringBuilder();
            for (Group group : Group.values()) {
                for (FilterRule rule : localRules.get(group)) {
                    sb.append(group.text).append('|').append(rule.raw()).append('\n');
                }
            }
            writeAtomic(rulesFile, sb.toString());
        }
    }

    private void persistRemoteSources() {
        StringBuilder sb = new StringBuilder();
        for (RemoteState state : remoteStates.values()) {
            RemoteRuleSource source = state.source;
            sb.append(source.id()).append('\t')
                    .append(sanitizeTab(source.name())).append('\t')
                    .append(source.url()).append('\t')
                    .append(source.group()).append('\t')
                    .append(source.intervalSeconds()).append('\t')
                    .append(source.enabled()).append('\n');
        }
        writeAtomic(sourcesFile, sb.toString());
    }

    private static String sanitizeTab(String value) {
        return value == null ? "" : value.replace('\t', ' ').replace('\n', ' ').trim();
    }

    private void writeCache(String id, String content) {
        writeAtomic(cacheFile(id), content);
    }

    private Path cacheFile(String id) {
        return cacheDir.resolve(id + ".rules");
    }

    private static void writeAtomic(Path target, String content) {
        try {
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path temp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.writeString(temp, content, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            System.err.println("[WARN] 规则文件写入失败: " + target + " - " + e.getMessage());
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }

    private static String sourceId(String url, String group) {
        String key = group + "|" + url.trim();
        return "src-" + Integer.toUnsignedString(key.hashCode(), 16);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private RuleSourceDto toDto(RemoteState state) {
        return new RuleSourceDto(state.source.id(), state.source.name(), state.source.url(),
                state.source.group(), state.source.intervalSeconds(), state.source.enabled(),
                state.rules.size(), state.status, state.lastError, state.lastSuccessEpochMs);
    }

    @Override
    public void close() {
        closed = true;
        scheduler.shutdownNow();
        downloader.close();
    }
}