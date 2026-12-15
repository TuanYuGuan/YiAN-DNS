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

package com.example.dns.web.auth;

/**
 * web-admin 侧密码哈希门面：全部委托 config 模块的权威实现
 * {@link com.example.dns.config.PasswordHasher}（PBKDF2WithHmacSHA256、12 万迭代、
 * 随机盐、常数时间比较），保证登录/迁移/DDNS 三处哈希口径完全一致。
 * 保留本类与既有公共 API，既有调用点与测试零改动。
 */
public final class PasswordHasher {

    private PasswordHasher() {
    }

    /** 生成新的加盐哈希（格式 {@code pbkdf2$iter$salt$hash}）。 */
    public static String hash(String rawPassword) {
        return com.example.dns.config.PasswordHasher.hash(rawPassword);
    }

    /** 常数时间比对明文与存储哈希。 */
    public static boolean matches(String rawPassword, String stored) {
        return com.example.dns.config.PasswordHasher.matches(rawPassword, stored);
    }

    /** 是否已是合法哈希格式（区分明文与哈希，防二次哈希）。 */
    public static boolean isHash(String value) {
        return com.example.dns.config.PasswordHasher.isHash(value);
    }

    /** 已是哈希原样返回，明文则加盐哈希（读取配置时防二次哈希）。 */
    public static String hashOrKeep(String value) {
        return com.example.dns.config.PasswordHasher.hashOrKeep(value);
    }
}