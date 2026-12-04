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

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 通用配置树：点分路径取值、类型宽容转换、深合并（嵌套 map 递归、列表与标量整体替换）。
 * 不可变；subset / deepMerge 返回新实例。
 */
public final class ConfigNode {

    private static final ConfigNode EMPTY = new ConfigNode(Map.of());

    private final Map<String, Object> data;

    private ConfigNode(Map<String, Object> data) {
        this.data = data;
    }

    public static ConfigNode empty() {
        return EMPTY;
    }

    @SuppressWarnings("unchecked")
    public static ConfigNode of(Object tree) {
        if (tree == null) {
            return EMPTY;
        }
        if (tree instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            map.forEach((k, v) -> copy.put(String.valueOf(k), v));
            return new ConfigNode(Collections.unmodifiableMap(copy));
        }
        throw new IllegalArgumentException("配置根节点必须是对象/映射，实际: " + tree.getClass().getSimpleName());
    }

    public Object get(String path) {
        if (path == null || path.isEmpty()) {
            return data;
        }
        Object cursor = data;
        for (String segment : path.split("\\.")) {
            if (!(cursor instanceof Map<?, ?> map)) {
                return null;
            }
            cursor = map.get(segment);
            if (cursor == null) {
                return null;
            }
        }
        return cursor;
    }

    public boolean has(String path) {
        return get(path) != null;
    }

    public String getString(String path, String defaultValue) {
        Object value = get(path);
        if (value == null) {
            return defaultValue;
        }
        return String.valueOf(value);
    }

    public int getInt(String path, int defaultValue) {
        Long value = asLong(get(path));
        if (value == null || value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            return defaultValue;
        }
        return value.intValue();
    }

    public long getLong(String path, long defaultValue) {
        Long value = asLong(get(path));
        return value == null ? defaultValue : value;
    }

    public double getDouble(String path, double defaultValue) {
        Object value = get(path);
        if (value instanceof Number number) {
            return number.doubleValue();
        }
        if (value instanceof String s) {
            try {
                return Double.parseDouble(s.trim());
            } catch (NumberFormatException e) {
                return defaultValue;
            }
        }
        return defaultValue;
    }

    public boolean getBoolean(String path, boolean defaultValue) {
        Object value = get(path);
        if (value instanceof Boolean b) {
            return b;
        }
        if (value instanceof String s) {
            if (s.equalsIgnoreCase("true") || s.equals("1")) {
                return true;
            }
            if (s.equalsIgnoreCase("false") || s.equals("0")) {
                return false;
            }
        }
        return defaultValue;
    }

    public List<Object> getList(String path) {
        Object value = get(path);
        if (value instanceof List<?> list) {
            return List.copyOf(list);
        }
        return List.of();
    }

    public List<String> getStringList(String path) {
        List<Object> raw = getList(path);
        List<String> out = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item != null) {
                out.add(String.valueOf(item));
            }
        }
        return List.copyOf(out);
    }

    public ConfigNode node(String path) {
        Object value = get(path);
        if (value instanceof Map<?, ?>) {
            return of(value);
        }
        return EMPTY;
    }

    public Map<String, Object> raw() {
        return data;
    }

    public Set<String> topLevelKeys() {
        return new LinkedHashSet<>(data.keySet());
    }

    public Object topLevel(String key) {
        return data.get(key);
    }

    public static ConfigNode deepMerge(ConfigNode base, ConfigNode overlay) {
        if (base == null || base.data.isEmpty()) {
            return overlay == null ? EMPTY : overlay;
        }
        if (overlay == null || overlay.data.isEmpty()) {
            return base;
        }
        return new ConfigNode(Collections.unmodifiableMap(deepMergeMaps(base.data, overlay.data)));
    }

    private static Map<String, Object> deepMergeMaps(Map<String, Object> base, Map<String, Object> overlay) {
        Map<String, Object> merged = new LinkedHashMap<>(base);
        for (Map.Entry<String, Object> entry : overlay.entrySet()) {
            String key = entry.getKey();
            Object overlayValue = entry.getValue();
            Object baseValue = merged.get(key);
            if (baseValue instanceof Map<?, ?> baseMap && overlayValue instanceof Map<?, ?> overlayMap) {
                @SuppressWarnings("unchecked")
                Map<String, Object> bm = (Map<String, Object>) baseMap;
                @SuppressWarnings("unchecked")
                Map<String, Object> om = (Map<String, Object>) overlayMap;
                merged.put(key, deepMergeMaps(bm, om));
            } else {
                merged.put(key, overlayValue);
            }
        }
        return merged;
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        return null;
    }
}