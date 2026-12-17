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

import com.example.dns.plugin.DnsConfigProvider;
import com.example.dns.plugin.PluginContext;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * 配置管理器：分层加载（内置默认 → 用户 YAML/JSON → 运行时覆盖层）、启动校验、
 * 变更通知（按顶层段广播）、插件配置访问（DnsConfigProvider）。
 * 加载流程：各 source 读树 → 顺序深合并 → 映射 DnsConfig → validate → 发布 + 广播 diff。
 */
public final class DnsConfigManager implements DnsConfigProvider {

    public static final String SECTION_SERVER = "server";
    public static final String SECTION_UPSTREAMS = "upstreams";
    public static final String SECTION_FILTER = "filter";
    public static final String SECTION_CACHE = "cache";
    public static final String SECTION_LOGGING = "logging";
    public static final String SECTION_WEB = "web";
    public static final String SECTION_PLUGINS = "plugins";
    public static final String SECTION_ALL = "*";

    private final DnsConfig defaults;
    private final List<ConfigSource> userSources;
    private final Map<String, List<ConfigChangeListener>> listeners = new ConcurrentHashMap<>();

    private volatile ConfigNode userMerged = ConfigNode.empty();
    private volatile ConfigNode rawUserMerged = ConfigNode.empty();
    private volatile ConfigNode runtimeOverlay = ConfigNode.empty();
    private volatile ConfigNode mergedTree;
    private volatile DnsConfig current;
    private volatile Path persistTarget;

    public DnsConfigManager(ConfigSource... userSources) {
        this(DnsConfig.defaults(), userSources);
    }

    public DnsConfigManager(DnsConfig defaults, ConfigSource... userSources) {
        this.defaults = Objects.requireNonNull(defaults, "defaults");
        List<ConfigSource> sources = new ArrayList<>(Arrays.asList(userSources));
        if (sources.isEmpty()) {
            // 未指定用户配置源时，Web 端保存默认写回工作目录 config.yaml（下次启动可被探测加载）
            sources.add(new YamlConfigSource(Path.of("config.yaml")));
        }
        this.userSources = List.copyOf(sources);
    }

    public static DnsConfigManager fromFiles(Path... files) {
        List<ConfigSource> sources = new ArrayList<>();
        for (Path file : files) {
            sources.add(ConfigSources.fromPath(file));
        }
        return new DnsConfigManager(sources.toArray(ConfigSource[]::new));
    }

    public synchronized DnsConfig load() throws IOException, ConfigValidationException {
        ConfigNode explicit = ConfigNode.empty();
        for (ConfigSource source : userSources) {
            explicit = ConfigNode.deepMerge(explicit, source.load());
        }
        this.rawUserMerged = explicit;
        ConfigNode userMergedTree = ConfigNode.deepMerge(ConfigNode.of(defaults.toTree()), explicit);
        ConfigNode merged = ConfigNode.deepMerge(userMergedTree, runtimeOverlay);
        // 显式树 = 用户配置文件 + 运行时覆盖层（均不含内置默认值），
        // 供 ConfigMapping 区分 auditLogRetention「未配置」与「显式配置」。
        ConfigNode explicitForMapping = ConfigNode.deepMerge(explicit, runtimeOverlay);
        DnsConfig config = ConfigMapping.toDnsConfig(merged, defaults, explicitForMapping);
        List<ConfigError> errors = config.validate();
        if (!errors.isEmpty()) {
            throw new ConfigValidationException(errors);
        }
        Set<String> changed = diffSections(this.mergedTree, merged);
        this.userMerged = userMergedTree;
        this.mergedTree = merged;
        this.current = config;
        if (!changed.isEmpty()) {
            notifyChanged(changed, config);
        }
        return config;
    }

    public synchronized void reload() throws IOException, ConfigValidationException {
        load();
    }

    /** v1.1.0-Beta3 JSONL 通道移除后的弃用字段清单（残留时静默忽略，仅供启动提示）。 */
    private static final List<String> DEPRECATED_LOGGING_KEYS =
            List.of("queryLogPath", "storageType", "retentionHours", "retentionDays");

    /**
     * 检测用户侧配置文件（不含内置默认值）中残留的已弃用 JSONL 配置项：
     * {@code logging.queryLogPath / storageType / retentionHours / retentionDays}。
     * <p>
     * 这些字段自 v1.1.0-Beta3 起已从内存模型删除：加载时静默忽略、校验不报错，
     * dns-proxy 依据本检测结果打一条 INFO 弃用提示；Web 保存写回的也是精简后的
     * 新结构，用户手工清理残留字段后本列表即为空。
     *
     * @return 残留的完整字段路径列表（如 {@code logging.storageType}）；无残留时为空
     */
    public List<String> deprecatedLoggingKeys() {
        ConfigNode logging = rawUserMerged.node("logging");
        List<String> found = new ArrayList<>();
        for (String key : DEPRECATED_LOGGING_KEYS) {
            if (logging.has(key)) {
                found.add("logging." + key);
            }
        }
        return List.copyOf(found);
    }

    /**
     * 指定 Web 保存的写回目标文件（YAML/JSON 按扩展名），未指定时不落盘。
     */
    public synchronized void persistTo(Path target) {
        this.persistTarget = target == null ? null : target.toAbsolutePath().normalize();
    }

    public Path persistTarget() {
        return persistTarget;
    }

    /**
     * 把「用户显式配置 + 运行时覆盖层」写回目标文件；写盘先于内存应用，
     * 保证保存失败的配置不会出现"运行期生效但重启丢失"的状态。
     */
    public synchronized void persist() throws IOException {
        persist(persistTarget, runtimeOverlay);
    }

    /**
     * 启动期管理员明文密码自动迁移（向后兼容红线）：
     * 若 {@code web.adminPassword} 仍为明文（非 {@code pbkdf2$} 哈希），生成加盐哈希并经
     * {@link #updateOverlay} 写回配置文件（校验→落盘→应用内存三步原子），随后把配置文件
     * 权限收紧为 {@code 600}（POSIX；Windows 等非 POSIX 平台跳过）。
     *
     * @return true 表示发生了明文→哈希迁移；false 表示已是哈希或迁移失败（本次仍以明文口径运行）
     */
    public synchronized boolean migrateAdminPassword() {
        String password = current().web().adminPassword();
        if (password == null || password.isEmpty() || PasswordHasher.isHash(password)) {
            return false;
        }
        String hashed = PasswordHasher.hash(password);
        try {
            updateOverlay(Map.of(SECTION_WEB, Map.of("adminPassword", hashed)));
        } catch (ConfigValidationException | RuntimeException e) {
            // 迁移失败不阻断启动：内存/登录仍按原明文口径运行，下次启动重试迁移
            System.err.println("[WARN] 管理员明文密码迁移写回失败（本次仍以明文口径运行）: "
                    + e.getMessage());
            return false;
        }
        hardenConfigFilePermissions();
        System.out.println("[WARN] 已检测到明文密码并自动迁移为哈希存储，请尽快在后台修改");
        return true;
    }

    /** 配置文件权限收紧为 600（仅属主可读写）；非 POSIX 平台静默跳过（建议性要求）。 */
    private void hardenConfigFilePermissions() {
        Path target = persistTarget;
        if (target == null || !Files.exists(target)) {
            return;
        }
        try {
            Files.setPosixFilePermissions(target,
                    EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException | SecurityException e) {
            // Windows 等非 POSIX 平台无 POSIX 权限位：跳过即可
        }
    }

    private void persist(Path target, ConfigNode overlay) throws IOException {
        if (target == null) {
            return;
        }
        ConfigNode explicit = ConfigNode.deepMerge(rawUserMerged, overlay);
        ConfigFileWriter.write(target, explicit.raw());
    }

    /**
     * 运行时覆盖层更新（如 Web 管理端保存）：patch 深合并入 overlay → 全量重映射校验 → 写回文件。
     * 校验或写盘失败则整体不应用（current 与磁盘保持一致）。
     */
    public synchronized void updateOverlay(Map<String, Object> patch) throws ConfigValidationException {
        Objects.requireNonNull(patch, "patch");
        ConfigNode newOverlay = ConfigNode.deepMerge(runtimeOverlay, ConfigNode.of(patch));
        ConfigNode newMerged = ConfigNode.deepMerge(userMerged, newOverlay);
        ConfigNode explicitForMapping = ConfigNode.deepMerge(rawUserMerged, newOverlay);
        DnsConfig config = ConfigMapping.toDnsConfig(newMerged, defaults, explicitForMapping);
        List<ConfigError> errors = config.validate();
        if (!errors.isEmpty()) {
            throw new ConfigValidationException(errors);
        }
        if (persistTarget != null) {
            try {
                persist(persistTarget, newOverlay);
            } catch (IOException e) {
                throw new ConfigPersistenceException("配置校验通过但写入文件失败: "
                        + persistTarget + " - " + e.getMessage(), e);
            }
        }
        Set<String> changed = diffSections(this.mergedTree, newMerged);
        this.runtimeOverlay = newOverlay;
        this.mergedTree = newMerged;
        this.current = config;
        if (!changed.isEmpty()) {
            notifyChanged(changed, config);
        }
    }

    public DnsConfig current() {
        DnsConfig config = current;
        return config == null ? defaults : config;
    }

    public ConfigNode mergedTree() {
        ConfigNode tree = mergedTree;
        return tree == null ? ConfigNode.of(defaults.toTree()) : tree;
    }

    public void addListener(String section, ConfigChangeListener listener) {
        listeners.computeIfAbsent(section, k -> new CopyOnWriteArrayList<>()).add(listener);
    }

    public void removeListener(String section, ConfigChangeListener listener) {
        List<ConfigChangeListener> list = listeners.get(section);
        if (list != null) {
            list.remove(listener);
        }
    }

    private void notifyChanged(Set<String> changedSections, DnsConfig config) {
        for (Map.Entry<String, List<ConfigChangeListener>> entry : listeners.entrySet()) {
            String section = entry.getKey();
            if (SECTION_ALL.equals(section)) {
                for (ConfigChangeListener listener : entry.getValue()) {
                    listener.onChange(SECTION_ALL, config);
                }
                continue;
            }
            if (changedSections.contains(section)) {
                for (ConfigChangeListener listener : entry.getValue()) {
                    listener.onChange(section, config);
                }
            }
        }
    }

    private static Set<String> diffSections(ConfigNode before, ConfigNode after) {
        if (before == null) {
            return after == null ? Set.of() : Set.copyOf(after.topLevelKeys());
        }
        if (after == null) {
            return Set.of();
        }
        Set<String> keys = new LinkedHashSet<>(before.topLevelKeys());
        keys.addAll(after.topLevelKeys());
        Set<String> changed = new LinkedHashSet<>();
        for (String key : keys) {
            if (!Objects.equals(before.topLevel(key), after.topLevel(key))) {
                changed.add(key);
            }
        }
        return changed;
    }

    @Override
    public String getString(String key) {
        return getString(key, null);
    }

    @Override
    public String getString(String key, String defaultValue) {
        return mergedTree().getString(key, defaultValue);
    }

    @Override
    public int getInt(String key, int defaultValue) {
        return mergedTree().getInt(key, defaultValue);
    }

    @Override
    public long getLong(String key, long defaultValue) {
        return mergedTree().getLong(key, defaultValue);
    }

    @Override
    public boolean getBoolean(String key, boolean defaultValue) {
        return mergedTree().getBoolean(key, defaultValue);
    }

    @Override
    public Map<String, String> subset(String prefix) {
        Map<String, String> out = new LinkedHashMap<>();
        flatten("", mergedTree().node(prefix).raw(), out);
        return out;
    }

    private static void flatten(String prefix, Map<String, Object> map, Map<String, String> out) {
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            String key = prefix.isEmpty() ? entry.getKey() : prefix + "." + entry.getKey();
            Object value = entry.getValue();
            if (value instanceof Map<?, ?> nested) {
                @SuppressWarnings("unchecked")
                Map<String, Object> typed = (Map<String, Object>) nested;
                flatten(key, typed, out);
            } else if (value != null) {
                out.put(key, String.valueOf(value));
            }
        }
    }

    @Override
    public String getName() {
        return "config-manager";
    }

    @Override
    public String getVersion() {
        return "1.0";
    }

    @Override
    public String getDescription() {
        return "分层配置管理与变更通知";
    }

    @Override
    public void start(PluginContext context) {
        if (current == null) {
            try {
                load();
            } catch (IOException | ConfigValidationException ex) {
                throw new IllegalStateException("配置加载失败", ex);
            }
        }
    }

    @Override
    public void stop() {
    }
}