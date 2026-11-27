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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Optional;

/**
 * 实例设备码管理器：负责 {@code <dataDir>/instance.uuid} 的生成、读取与原子持久化。
 *
 * <p><b>生成顺序</b>：</p>
 * <ol>
 *   <li>优先读取 {@code instance.uuid}（32 位小写十六进制）——重启/掉电/强杀后保持不变；</li>
 *   <li>文件缺失或内容损坏 → {@link InstanceFingerprint#createUuidCode()}
 *       （MAC + OS 特征 SHA-256）；</li>
 *   <li>硬件 MAC 全部获取失败/采集超时（容器场景）→
 *       {@link InstanceFingerprint#randomUuidCode()} 兜底。</li>
 * </ol>
 *
 * <p><b>原子写</b>：先写入同目录临时文件，再 {@code ATOMIC_MOVE + REPLACE_EXISTING}
 * 覆盖目标；文件系统不支持原子移动时回退普通替换。写入失败只记 WARN 并保留
 * 内存值，不阻断 DNS 启动与遥测上报。</p>
 *
 * <p><b>隐私边界</b>：落盘内容仅为哈希后的设备码，不含 MAC、主机名、IP。</p>
 *
 * <p><b>线程安全</b>：构造期一次性初始化，之后 {@link #uuidCode()} 只读
 * （{@code volatile} 保证安全发布）。</p>
 *
 * <p><b>部署提示</b>：Docker 部署若希望保持设备唯一性，必须挂载 {@code data/} 目录，
 * 否则容器重建后文件丢失、设备码会被重新生成。</p>
 */
public final class InstanceUuidManager {

    /** 设备码文件名（位于 data 目录根下）。 */
    public static final String FILE_NAME = "instance.uuid";

    private final Path file;
    private final String uuidCode;

    /**
     * 从数据目录加载或创建设备码。
     *
     * @param dataDir 数据目录（如 {@code ./data}）；为 {@code null} 时回退当前目录
     */
    public InstanceUuidManager(Path dataDir) {
        Path base = dataDir == null ? Path.of(".") : dataDir;
        this.file = base.toAbsolutePath().resolve(FILE_NAME);
        this.uuidCode = loadOrCreate();
    }

    /**
     * 当前实例设备码（32 位小写十六进制，可直接用于遥测上报）。
     *
     * @return 持久化或内存态设备码
     */
    public String uuidCode() {
        return uuidCode;
    }

    /**
     * 设备码文件路径（测试与诊断用）。
     *
     * @return 绝对路径
     */
    public Path file() {
        return file;
    }

    private String loadOrCreate() {
        String existing = readExisting();
        if (existing != null) {
            return existing;
        }
        String generated = InstanceFingerprint.createUuidCode()
                .orElseGet(InstanceFingerprint::randomUuidCode);
        persist(generated);
        return generated;
    }

    /**
     * 读取已落盘设备码；缺失/损坏/不可读返回 {@code null}（触发重新生成）。
     */
    private String readExisting() {
        try {
            if (!Files.isRegularFile(file)) {
                return null;
            }
            String text = Files.readString(file, StandardCharsets.UTF_8).trim().toLowerCase(Locale.ROOT);
            if (InstanceFingerprint.isValidUuidCode(text)) {
                return text;
            }
            System.err.println("[WARN] instance.uuid 内容非法，将重新生成设备码");
            return null;
        } catch (IOException | SecurityException ex) {
            System.err.println("[WARN] 读取 instance.uuid 失败，将重新生成设备码: " + ex.getMessage());
            return null;
        }
    }

    /**
     * 原子落盘设备码：临时文件 + 原子移动，失败回退普通覆盖。
     *
     * @param value 已生成的 32 位设备码
     */
    private void persist(String value) {
        Path parent = file.getParent();
        try {
            if (parent != null) {
                Files.createDirectories(parent);
            }
        } catch (IOException | SecurityException ex) {
            warnPersistFailure(ex);
            return;
        }
        Path temp = null;
        try {
            temp = Files.createTempFile(parent, FILE_NAME, ".tmp");
            Files.writeString(temp, value, StandardCharsets.UTF_8);
            try {
                Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | SecurityException ex) {
            warnPersistFailure(ex);
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // 临时文件清理失败不影响主流程
                }
            }
        }
    }

    private static void warnPersistFailure(Exception ex) {
        Optional<String> message = Optional.ofNullable(ex.getMessage());
        System.err.println("[WARN] 写入 instance.uuid 失败（本次使用内存设备码，重启可能变化）: "
                + message.orElse(ex.getClass().getSimpleName()));
    }
}