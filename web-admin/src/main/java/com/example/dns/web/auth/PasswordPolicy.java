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

package com.example.dns.web.auth;

import java.util.Locale;
import java.util.Set;

/**
 * 口令策略（等保二级 A1）。
 *
 * <p><b>开关语义（{@code compliance.level2Enabled}）：</b></p>
 * <ul>
 *   <li><b>关闭</b>：完全沿用历史策略——长度 6-128 字符，不做复杂度/弱口令/
 *       用户名/有效期约束（与改造前行为逐字节一致）；</li>
 *   <li><b>开启</b>：长度 ≥8，且大写字母、小写字母、数字、特殊字符四类中
 *       至少包含三类（覆盖「至少三类」要求）；禁止与用户名相同；拒绝内置
 *       常见弱口令；口令有效期 90 天，过期或旧口令不合规时登录成功后
 *       引导强制改密（不立即失效，避免旧部署被整体锁死）。</li>
 * </ul>
 *
 * <p>本类为纯函数策略，无 IO、无状态，便于独立单测；调用方（{@link UserService}）
 * 负责读取当前配置快照决定开关值。</p>
 */
public final class PasswordPolicy {

    /** 关闭等保开关时的历史长度下限（兼容旧用户与旧测试）。 */
    public static final int MIN_LENGTH = 6;
    /** 开启等保开关时的长度下限。 */
    public static final int MIN_LENGTH_LEVEL2 = 8;
    /** 长度上限（PBKDF2 输入上限，防超长口令拖慢哈希）。 */
    public static final int MAX_LENGTH = 128;
    /** 等保二端口令有效期：90 天。 */
    public static final long MAX_AGE_MS = 90L * 24 * 3_600_000L;

    /**
     * 常见弱口令（小写比较）。仅内置小型黑名单，覆盖测评常见探测口令；
     * 生产可通过前端/配置扩展策略时再补全。
     */
    private static final Set<String> WEAK_PASSWORDS = Set.of(
            "123456", "1234567", "12345678", "123456789", "1234567890",
            "111111", "11111111", "88888888", "666666", "000000",
            "password", "password1", "passw0rd", "p@ssw0rd", "admin",
            "admin123", "admin@123", "administrator", "root", "toor",
            "qwerty", "qwerty123", "1qaz2wsx", "zaq12wsx", "abc123",
            "abc12345", "letmein", "iloveyou", "welcome", "monkey",
            "dragon", "sunshine", "master", "shadow", "superman");

    private PasswordPolicy() {
    }

    /**
     * 新建/重置口令校验（管理端写入口）。
     *
     * @param username 目标用户名（可为 null：仅做通用校验）
     * @param password 明文口令
     * @param level2   等保二级开关
     * @throws IllegalArgumentException 不符合当前策略（消息可直接回显前端）
     */
    public static void validate(String username, String password, boolean level2) {
        if (password == null || password.length() < MIN_LENGTH || password.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("密码长度必须为 " + MIN_LENGTH + "-" + MAX_LENGTH
                    + " 字符");
        }
        if (!level2) {
            return;
        }
        if (password.length() < MIN_LENGTH_LEVEL2) {
            throw new IllegalArgumentException("等保二级要求：密码长度必须至少 "
                    + MIN_LENGTH_LEVEL2 + " 字符");
        }
        if (categoryCount(password) < 3) {
            throw new IllegalArgumentException(
                    "等保二级要求：密码必须包含大写字母、小写字母、数字、特殊字符中的至少三类");
        }
        if (username != null && !username.isBlank()
                && password.equalsIgnoreCase(username.trim())) {
            throw new IllegalArgumentException("密码不能与用户名相同");
        }
        if (WEAK_PASSWORDS.contains(password.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("密码属于常见弱口令，请更换更复杂的口令");
        }
    }

    /** 是否满足等保二级复杂度（长度 ≥8 + 四类中至少三类 + 非用户名 + 非弱口令）。 */
    public static boolean compliant(String username, String password) {
        if (password == null || password.length() < MIN_LENGTH_LEVEL2
                || password.length() > MAX_LENGTH) {
            return false;
        }
        if (categoryCount(password) < 3) {
            return false;
        }
        if (username != null && !username.isBlank()
                && password.equalsIgnoreCase(username.trim())) {
            return false;
        }
        return !WEAK_PASSWORDS.contains(password.toLowerCase(Locale.ROOT));
    }

    /**
     * 口令是否已超过 90 天有效期。
     * <p>{@code lastChangeMs=0} 表示迁移前未知：不判定过期——但等保开启时
     * {@link UserService} 会在首次登录成功的瞬间把 0 种子为当前时间（宽限期一次），
     * 此后按 90 天正常计时；合规关闭时 0 永远保持 0（历史行为逐字节不变）。</p>
     */
    public static boolean expired(long lastChangeMs, long nowMs, boolean level2) {
        return level2 && lastChangeMs > 0L && nowMs - lastChangeMs > MAX_AGE_MS;
    }

    /**
     * 登录会话快照用的口令过期基准时刻（epoch 毫秒）。
     *
     * @param lastChangeMs 最近改密时间（0=迁移前未知）
     * @param level2       等保二级开关（关闭时恒 0 = 不参与复验，历史行为）
     * @return 过期基准 {@code lastChangeMs + MAX_AGE_MS}；不适用时返回 0
     */
    public static long passwordExpiresAt(long lastChangeMs, boolean level2) {
        return level2 && lastChangeMs > 0L ? lastChangeMs + MAX_AGE_MS : 0L;
    }

    /**
     * 登录成功后是否应把会话标记为「强制改密」。
     *
     * <p>判定顺序：数据库强制改密标志 → 口令过期 → 旧口令不符合新复杂度
     * （需求：旧用户不立即失效，登录成功后引导改密）。</p>
     *
     * @param username    用户名
     * @param rawPassword 本次登录明文
     * @param lastChange  最近改密时间（0=未知）
     * @param flagged     数据库 must_change_password 标志
     * @param nowMs       当前时间
     * @param level2      等保二级开关
     * @return true 表示需强制改密
     */
    public static boolean needsChange(String username, String rawPassword, long lastChange,
                                      boolean flagged, long nowMs, boolean level2) {
        if (flagged) {
            return true;
        }
        if (!level2) {
            return false;
        }
        return expired(lastChange, nowMs, true) || !compliant(username, rawPassword);
    }

    /** 口令类别计数：大写、小写、数字、特殊（非字母数字）。NULL 计 0。 */
    static int categoryCount(String password) {
        boolean upper = false;
        boolean lower = false;
        boolean digit = false;
        boolean special = false;
        for (int i = 0; i < password.length(); i++) {
            char c = password.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                upper = true;
            } else if (c >= 'a' && c <= 'z') {
                lower = true;
            } else if (c >= '0' && c <= '9') {
                digit = true;
            } else {
                special = true;
            }
        }
        return (upper ? 1 : 0) + (lower ? 1 : 0) + (digit ? 1 : 0) + (special ? 1 : 0);
    }
}