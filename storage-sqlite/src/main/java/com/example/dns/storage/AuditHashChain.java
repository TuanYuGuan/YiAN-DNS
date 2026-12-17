/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.storage;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * 审计日志哈希链计算（等保二级审计防删改）。
 *
 * <p>哈希输入固定为字段顺序：
 * {@code prev_hash + NUL + timestamp + NUL + username + NUL + client_ip + NUL +
 * action + NUL + target + NUL + details}，UTF-8 编码后做 SHA-256，输出 64 位
 * 小写十六进制。NUL 分隔避免 details 中的换行/竖线等字符造成字段拼接歧义；
 * 字段缺失统一归一为空串。首条链记录的前驱为 {@link #GENESIS}。</p>
 *
 * <p><b>调用约束：</b>本类只在审计写入路径（{@code AuditLogService} 后台刷盘线程/
 * 清空审批同步路径）调用，绝不进入 DNS 查询热路径。</p>
 */
public final class AuditHashChain {

    /** 固定初始前驱：64 个 0。 */
    public static final String GENESIS = "0".repeat(64);

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private AuditHashChain() {
    }

    /**
     * 计算一条审计记录的哈希。
     *
     * @param record 审计记录；其 {@code prevHash} 为 null 时按 {@link #GENESIS} 处理
     * @return 64 位小写十六进制 SHA-256
     */
    public static String hash(AuditLogRecord record) {
        String prev = record.prevHash() == null || record.prevHash().isBlank()
                ? GENESIS : record.prevHash();
        String payload = String.join("\u0000",
                prev,
                Long.toString(record.timestampEpochMs()),
                nullToEmpty(record.username()),
                nullToEmpty(record.clientIp()),
                nullToEmpty(record.action()),
                nullToEmpty(record.target()),
                nullToEmpty(record.details()));
        return sha256Hex(payload);
    }

    /** 判断文本是否为合法的 64 位小写十六进制哈希。 */
    public static boolean isHash(String value) {
        return value != null && value.matches("[0-9a-f]{64}");
    }

    /** UTF-8 文本 SHA-256（十六进制小写）。 */
    static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                out.append(HEX[(b >>> 4) & 0x0F]).append(HEX[b & 0x0F]);
            }
            return out.toString().toLowerCase(Locale.ROOT);
        } catch (NoSuchAlgorithmException e) {
            // JDK 必须提供 SHA-256；此分支只防理论上的运行时裁剪
            throw new IllegalStateException("JDK 缺少 SHA-256 实现", e);
        }
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}