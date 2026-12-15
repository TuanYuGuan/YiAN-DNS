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

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

/**
 * 权威密码哈希工具（PBKDF2WithHmacSHA256，迭代 {@value #ITERATIONS}、随机盐 16 字节）。
 * 存储格式：{@code pbkdf2$iterations$saltB64$hashB64}，校验用
 * {@link MessageDigest#isEqual} 常数时间比较（防时序侧信道）。
 * <p>
 * 本类位于 config 模块（配置持久化层），供 config 明文→哈希迁移、web-admin 登录校验、
 * DDNS Basic 校验共用同一实现，避免多处哈希口径漂移。仅依赖 JDK 内置
 * {@code javax.crypto}，零新增第三方依赖。
 */
public final class PasswordHasher {

    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    /** 迭代次数（需求红线：≥ 120000）。 */
    public static final int ITERATIONS = 120_000;
    private static final int SALT_BYTES = 16;
    private static final int KEY_BITS = 256;
    /** 存储格式前缀，用于 {@link #isHash} 判定。 */
    public static final String PREFIX = "pbkdf2$";
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHasher() {
    }

    /** 生成新的加盐哈希（随机盐 + 高迭代），格式 {@code pbkdf2$...}。 */
    public static String hash(String rawPassword) {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] hash = pbkdf2(rawPassword == null ? "" : rawPassword, salt, ITERATIONS);
        return PREFIX + ITERATIONS + "$"
                + Base64.getEncoder().encodeToString(salt) + "$"
                + Base64.getEncoder().encodeToString(hash);
    }

    /** 常数时间比对明文与存储值（存储值为哈希时走 PBKDF2，格式非法返回 false）。 */
    public static boolean matches(String rawPassword, String stored) {
        if (rawPassword == null || stored == null || !stored.startsWith(PREFIX)) {
            return false;
        }
        String[] parts = stored.split("\\$");
        if (parts.length != 4) {
            return false;
        }
        try {
            int iterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            byte[] actual = pbkdf2(rawPassword, salt, iterations);
            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** 是否已是合法哈希格式（用于区分「明文待迁移」与「已哈希」）。 */
    public static boolean isHash(String value) {
        return value != null && value.startsWith(PREFIX) && value.split("\\$").length == 4;
    }

    /**
     * 已是哈希则原样返回，否则（明文）加盐哈希。
     * 用于读取配置时避免对已哈希值二次哈希。
     */
    public static String hashOrKeep(String value) {
        if (value == null) {
            return hash("");
        }
        return isHash(value) ? value : hash(value);
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, KEY_BITS);
            return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("PBKDF2 不可用", e);
        }
    }
}