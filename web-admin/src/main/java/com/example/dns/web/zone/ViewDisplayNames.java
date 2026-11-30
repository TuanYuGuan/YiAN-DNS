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

package com.example.dns.web.zone;

import com.example.dns.web.http.JsonSupport;
import com.example.dns.zone.ViewDirectoryName;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 视图展示名称存储：{@code <dataDir>/zones/views.json}，Key 为物理目录名，Value 为自定义名称。
 *
 * <p><b>物理目录永远不变：</b>本类只读写展示名称映射，绝不调用 {@code Files.move}
 * 重命名 {@code v4_...} / {@code default} 目录，避免 Zone 解析路径与 watcher 失效。</p>
 *
 * <p><b>原子写：</b>写入统一走 {@link ZoneFileEditor#writeAtomically(Path, String)}：
 * 同目录 {@code views.json.tmp-<uuid>} 临时文件 + ATOMIC_MOVE；后缀不是 {@code .zone}，
 * 不会被 ZoneManager 当作区文件读取。</p>
 *
 * <p><b>优雅降级：</b>{@link #load(Path)} 对缺失/损坏的 JSON 返回空映射，
 * 状态接口回退目录 ID；“default” 缺省展示为“默认基线”。</p>
 *
 * <p>并发：本类自身不加锁，调用方 {@code ZoneController} 必须把所有写操作放在
 * 其 {@code ReentrantLock} 内。</p>
 */
public final class ViewDisplayNames {

    /** 文件名。 */
    public static final String FILE_NAME = "views.json";
    /** default 视图在未自定义时的展示名（基线视图，全部网段回退的公共解析层）。 */
    public static final String DEFAULT_DISPLAY_NAME = "默认基线";
    /** 展示名最大长度。 */
    public static final int MAX_LENGTH = 64;

    private ViewDisplayNames() {
    }

    /**
     * 读取展示名称映射；文件缺失或损坏时返回空映射（不抛异常）。
     *
     * @param zonesDir {@code data/zones} 目录
     * @return 不可变映射（可能为空）
     */
    @SuppressWarnings("unchecked")
    public static Map<String, String> load(Path zonesDir) {
        Path file = zonesDir.resolve(FILE_NAME);
        if (!Files.isRegularFile(file)) {
            return Map.of();
        }
        try (InputStream in = Files.newInputStream(file)) {
            Map<?, ?> raw = JsonSupport.read(in, Map.class);
            Map<String, String> result = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : raw.entrySet()) {
                if (entry.getKey() instanceof String key
                        && entry.getValue() instanceof String value) {
                    String id = key.strip();
                    String name = value.strip();
                    if (!id.isEmpty() && !name.isEmpty() && !id.equals(name)) {
                        result.put(id, name);
                    }
                }
            }
            return Map.copyOf(result);
        } catch (IOException | RuntimeException e) {
            // views.json 损坏/不可读：优雅降级，前端展示目录 ID
            return Map.of();
        }
    }

    /**
     * 获取展示名：自定义优先；default 缺省“默认基线”；其他缺省目录 ID。
     *
     * @param names  映射
     * @param viewId 物理目录名
     * @return 展示名
     */
    public static String displayName(Map<String, String> names, String viewId) {
        String custom = names.get(viewId);
        if (custom != null && !custom.isBlank()) {
            return custom;
        }
        return ViewDirectoryName.DEFAULT.equals(viewId) ? DEFAULT_DISPLAY_NAME : viewId;
    }

    /**
     * 读取并获取展示名（会读取 views.json）。
     *
     * @param zonesDir {@code data/zones}
     * @param viewId   物理目录名
     * @return 展示名
     */
    public static String displayName(Path zonesDir, String viewId) {
        return displayName(load(zonesDir), viewId);
    }

    /**
     * 更新展示名并原子写回。null/空/等于目录 ID（default 等于“默认基线”）时删除映射。
     *
     * @param zonesDir    {@code data/zones}
     * @param viewId      物理目录名
     * @param displayName 新展示名
     * @throws IOException              写入失败
     * @throws IllegalArgumentException 展示名非法
     */
    public static void update(Path zonesDir, String viewId, String displayName) throws IOException {
        String normalized = normalize(displayName);
        Map<String, String> current = new LinkedHashMap<>(load(zonesDir));
        if (normalized == null || normalized.equals(viewId)
                || (ViewDirectoryName.DEFAULT.equals(viewId)
                && DEFAULT_DISPLAY_NAME.equals(normalized))) {
            current.remove(viewId);
        } else {
            current.put(viewId, normalized);
        }
        write(zonesDir, current);
    }

    /**
     * 删除某个视图的展示名映射（删除视图目录后调用）。
     *
     * @param zonesDir {@code data/zones}
     * @param viewId   物理目录名
     * @throws IOException 写入失败
     */
    public static void remove(Path zonesDir, String viewId) throws IOException {
        Map<String, String> current = new LinkedHashMap<>(load(zonesDir));
        if (current.remove(viewId) != null) {
            write(zonesDir, current);
        }
    }

    /**
     * 展示名规范化：去首尾空白、限制长度、拒绝控制字符；空串视为清除。
     *
     * @param raw 原始展示名
     * @return 规范化名称；null 表示清除自定义名称
     * @throws IllegalArgumentException 超长/含控制字符
     */
    public static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.strip();
        if (value.isEmpty()) {
            return null;
        }
        if (value.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("显示名称不能超过 " + MAX_LENGTH + " 个字符");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException("显示名称不能包含控制字符");
            }
        }
        return value;
    }

    private static void write(Path zonesDir, Map<String, String> names) throws IOException {
        Files.createDirectories(zonesDir);
        // 原子写；临时文件 views.json.tmp-<uuid> 不是 .zone，watcher 不会误读
        ZoneFileEditor.writeAtomically(zonesDir.resolve(FILE_NAME), JsonSupport.write(names));
    }
}