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
import java.util.function.BooleanSupplier;

/**
 * 授权设置的持久化存储：{@code <dataDir>/license.json}，原子写回。
 *
 * <p>字段：{@code apiKey}（明文，客户端必须持有才能调用授权服务器）、
 * {@code telemetryEnabled}（遥测唯一开关）与 {@code telemetryNoticeSeen}
 * （首次登录隐私说明已告知状态，按实例）。
 * 文件损坏/缺失时回退 {@link LicenseSettings#defaults(boolean)}：
 * 社区版遥测开启、等保二级默认关闭、告知状态未确认。</p>
 *
 * <p><b>默认态规则</b>：仅当文件不存在/损坏或缺少 {@code telemetryEnabled} 键时按
 * {@code level2Enabled} 决定默认；显式写入的 {@code false} 一律保留（尊重既有选择）。</p>
 *
 * <p><b>安全假设</b>：{@code license.json} 仅本机管理员可读；
 * 日志与 API 响应只输出掩码（见 {@link LicenseSettings#maskedApiKey()}）。</p>
 */
public final class LicenseSettingsStore {

    private static final String FILE_NAME = "license.json";

    private final Path file;
    private final BooleanSupplier level2Enabled;
    private volatile LicenseSettings current;

    public LicenseSettingsStore(Path dataDir) {
        this(dataDir, () -> false);
    }

    /**
     * @param dataDir       数据目录
     * @param level2Enabled 等保二级开关（仅决定缺省遥测默认态，热读取）
     */
    public LicenseSettingsStore(Path dataDir, BooleanSupplier level2Enabled) {
        Path dir = dataDir.toAbsolutePath();
        this.file = dir.resolve(FILE_NAME);
        this.level2Enabled = level2Enabled == null ? () -> false : level2Enabled;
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
     * @param apiKey            新的 API Key（空串 = 清除绑定）
     * @param telemetryEnabled  遥测开关
     * @param telemetryNoticeSeen 已告知状态
     * @return 已持久化并生效返回 true；写盘失败返回 false（内存未变更）
     */
    public synchronized boolean update(String apiKey, Boolean telemetryEnabled,
                                        Boolean telemetryNoticeSeen) {
        String nextKey = apiKey == null ? current.apiKey() : apiKey.trim();
        boolean nextTelemetry = telemetryEnabled == null
                ? current.telemetryEnabled() : telemetryEnabled;
        boolean nextNotice = telemetryNoticeSeen == null
                ? current.telemetryNoticeSeen() : telemetryNoticeSeen;
        LicenseSettings next = new LicenseSettings(nextKey, nextTelemetry, nextNotice);
        if (!persist(next)) {
            return false;
        }
        current = next;
        return true;
    }

    /** 兼容更新：只改 Key 与遥测开关，告知状态保持原值。 */
    public boolean update(String apiKey, Boolean telemetryEnabled) {
        return update(apiKey, telemetryEnabled, null);
    }

    /** 标记首次登录隐私说明已告知并持久化（幂等）。 */
    public boolean markTelemetryNoticeSeen() {
        return update(null, null, true);
    }

    private LicenseSettings load() {
        if (!Files.isRegularFile(file)) {
            return LicenseSettings.defaults(level2Enabled.getAsBoolean());
        }
        try {
            JsonNode root = JsonSupport.MAPPER.readTree(Files.readString(file, StandardCharsets.UTF_8));
            if (root == null || !root.isObject()) {
                return LicenseSettings.defaults(level2Enabled.getAsBoolean());
            }
            String apiKey = root.path("apiKey").asText("");
            // 缺键 = 新装/旧版配置：按当前合规等级决定默认；显式 false 必须保留
            boolean telemetry = root.has("telemetryEnabled")
                    ? root.path("telemetryEnabled").asBoolean(true)
                    : !level2Enabled.getAsBoolean();
            boolean noticeSeen = root.path("telemetryNoticeSeen").asBoolean(false);
            return new LicenseSettings(apiKey, telemetry, noticeSeen);
        } catch (IOException | RuntimeException e) {
            System.err.println("[WARN] 读取授权设置失败，回退默认值: " + e.getMessage());
            return LicenseSettings.defaults(level2Enabled.getAsBoolean());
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
            node.put("telemetryNoticeSeen", settings.telemetryNoticeSeen());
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