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

import com.example.dns.web.http.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * 授权设置的持久化存储：{@code <dataDir>/license.json}，原子写回。
 *
 * <p>字段：{@code apiKey}（明文，客户端必须持有才能调用授权服务器）与
 * {@code telemetryEnabled}。文件损坏/缺失时回退默认值（未绑定、遥测关闭）。
 * 内存持有 volatile 快照，读取无锁。</p>
 *
 * <p><b>安全假设</b>：{@code license.json} 仅本机管理员可读；
 * 日志与 API 响应只输出掩码（见 {@link LicenseSettings#maskedApiKey()}）。</p>
 */
public final class LicenseSettingsStore {

    private static final String FILE_NAME = "license.json";

    private final Path file;
    private volatile LicenseSettings current;

    public LicenseSettingsStore(Path dataDir) {
        Path dir = dataDir.toAbsolutePath();
        this.file = dir.resolve(FILE_NAME);
        this.current = load();
    }

    /** 当前快照（不可变，读无锁）。 */
    public LicenseSettings current() {
        return current;
    }

    /**
     * 更新设置并原子写盘；参数为 {@code null} 表示保持原值。
     *
     * <p><b>一致性契约</b>：只有写盘成功才更新内存快照；写盘失败返回 {@code false}
     * 且内存保持上一次成功值，避免“内存已改、重启丢失”的假成功。</p>
     *
     * @param apiKey          新的 API Key（空串 = 清除绑定）
     * @param telemetryEnabled 遥测开关
     * @return 已持久化并生效返回 true；写盘失败返回 false（内存未变更）
     */
    public synchronized boolean update(String apiKey, Boolean telemetryEnabled) {
        String nextKey = apiKey == null ? current.apiKey() : apiKey.trim();
        boolean nextTelemetry = telemetryEnabled == null
                ? current.telemetryEnabled() : telemetryEnabled;
        LicenseSettings next = new LicenseSettings(nextKey, nextTelemetry);
        if (!persist(next)) {
            return false;
        }
        current = next;
        return true;
    }

    private LicenseSettings load() {
        if (!Files.isRegularFile(file)) {
            return LicenseSettings.defaults();
        }
        try {
            JsonNode root = JsonSupport.MAPPER.readTree(Files.readString(file, StandardCharsets.UTF_8));
            if (root == null || !root.isObject()) {
                return LicenseSettings.defaults();
            }
            String apiKey = root.path("apiKey").asText("");
            boolean telemetry = root.path("telemetryEnabled").asBoolean(false);
            return new LicenseSettings(apiKey, telemetry);
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] 读取授权设置失败，回退默认值: " + e.getMessage());
            return LicenseSettings.defaults();
        }
    }

    private boolean persist(LicenseSettings settings) {
        try {
            Path parent = file.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            ObjectNode node = JsonSupport.MAPPER.createObjectNode();
            node.put("apiKey", settings.apiKey());
            node.put("telemetryEnabled", settings.telemetryEnabled());
            Path temp = file.resolveSibling(FILE_NAME + ".tmp");
            Files.writeString(temp, JsonSupport.MAPPER.writeValueAsString(node),
                    StandardCharsets.UTF_8);
            try {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            restrictPermissions(file);
            return true;
        } catch (IOException e) {
            System.err.println("[WARN] 写入授权设置失败: " + e.getMessage());
            return false;
        }
    }

    /**
     * 尽力收紧授权文件权限为仅属主可读写（0600）。
     * Windows / 非 POSIX 文件系统不支持时静默跳过（由部署层 ACL 兜底）。
     */
    private static void restrictPermissions(Path target) {
        try {
            Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // 非 POSIX 平台：权限交由部署层管理
        }
    }
}