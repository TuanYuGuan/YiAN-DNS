package com.example.dns.config;

import com.example.dns.plugin.DnsConfigProvider;
import com.example.dns.plugin.PluginContext;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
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
    private volatile ConfigNode runtimeOverlay = ConfigNode.empty();
    private volatile ConfigNode mergedTree;
    private volatile DnsConfig current;

    public DnsConfigManager(ConfigSource... userSources) {
        this(DnsConfig.defaults(), userSources);
    }

    public DnsConfigManager(DnsConfig defaults, ConfigSource... userSources) {
        this.defaults = Objects.requireNonNull(defaults, "defaults");
        this.userSources = List.copyOf(Arrays.asList(userSources));
    }

    public static DnsConfigManager fromFiles(Path... files) {
        List<ConfigSource> sources = new ArrayList<>();
        for (Path file : files) {
            sources.add(ConfigSources.fromPath(file));
        }
        return new DnsConfigManager(sources.toArray(ConfigSource[]::new));
    }

    public synchronized DnsConfig load() throws IOException, ConfigValidationException {
        ConfigNode userMergedTree = ConfigNode.of(defaults.toTree());
        for (ConfigSource source : userSources) {
            userMergedTree = ConfigNode.deepMerge(userMergedTree, source.load());
        }
        ConfigNode merged = ConfigNode.deepMerge(userMergedTree, runtimeOverlay);
        DnsConfig config = ConfigMapping.toDnsConfig(merged, defaults);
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

    /**
     * 运行时覆盖层更新（如 Web 管理端保存）：patch 深合并入 overlay → 全量重映射校验。
     * 校验失败则整体不应用（current 保持不变）。
     */
    public synchronized void updateOverlay(Map<String, Object> patch) throws ConfigValidationException {
        Objects.requireNonNull(patch, "patch");
        ConfigNode newOverlay = ConfigNode.deepMerge(runtimeOverlay, ConfigNode.of(patch));
        ConfigNode newMerged = ConfigNode.deepMerge(userMerged, newOverlay);
        DnsConfig config = ConfigMapping.toDnsConfig(newMerged, defaults);
        List<ConfigError> errors = config.validate();
        if (!errors.isEmpty()) {
            throw new ConfigValidationException(errors);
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