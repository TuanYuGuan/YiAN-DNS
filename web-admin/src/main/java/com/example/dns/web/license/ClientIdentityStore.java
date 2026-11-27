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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

/**
 * 匿名客户端标识：{@code <dataDir>/client-id.txt}，首次启动生成 UUID 并持久化。
 *
 * <p>仅用于社区版匿名遥测的活跃客户端去重，不含主机名、MAC、IP 等可识别信息；
 * 授权版上报不使用该标识。</p>
 *
 * <p><b>线程安全</b>：构造期一次性初始化，之后只读。</p>
 */
public final class ClientIdentityStore {

    private static final String FILE_NAME = "client-id.txt";
    private static final int MAX_LENGTH = 64;

    private final Path file;
    private final String clientId;

    public ClientIdentityStore(Path dataDir) {
        this.file = dataDir.toAbsolutePath().resolve(FILE_NAME);
        this.clientId = loadOrCreate();
    }

    /** 持久化的匿名客户端标识（UUID 字符串）。 */
    public String clientId() {
        return clientId;
    }

    private String loadOrCreate() {
        try {
            if (Files.isRegularFile(file)) {
                String existing = Files.readString(file, StandardCharsets.UTF_8).trim();
                if (!existing.isEmpty() && existing.length() <= MAX_LENGTH) {
                    return existing;
                }
            }
            String generated = UUID.randomUUID().toString();
            Path parent = file.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(file, generated, StandardCharsets.UTF_8);
            return generated;
        } catch (IOException e) {
            // 写入失败：使用内存标识（仅影响匿名去重，重启动会变化，不阻断遥测）
            System.err.println("[WARN] 读取/创建匿名客户端标识失败: " + e.getMessage());
            return UUID.randomUUID().toString();
        }
    }
}