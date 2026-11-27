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

/**
 * 一条操作日志（Audit Log）：谁（username）、从哪里（clientIp）在什么时间
 * （timestampEpochMs）对什么对象（target）做了什么动作（action），
 * details 携带补充信息（如配置 patch 顶层键、失败原因）。
 *
 * @param timestampEpochMs 事件发生时间（epoch 毫秒）
 * @param username         操作者用户名；未认证场景（如登录失败）用尝试的用户名或 {@code anonymous}
 * @param clientIp         客户端 IP（IPv4/IPv6 文本），未知时为空串
 * @param action           动作标识（英文常量，如 {@code LOGIN_SUCCESS}、{@code CONFIG_UPDATE}）
 * @param target           作用对象（如 {@code config.yaml}、{@code maintenance/clear-stats}），可为空串
 * @param details          附加描述（截断至多 512 字符防大 payload 撑爆库），可为空串
 */
public record AuditLogRecord(long timestampEpochMs,
                             String username,
                             String clientIp,
                             String action,
                             String target,
                             String details) {

    /** details 落库长度上限（字符）。 */
    public static final int MAX_DETAILS_LENGTH = 512;
    /** 客户端 IP 长度上限（字符）。 */
    public static final int MAX_CLIENT_IP_LENGTH = 64;

    public AuditLogRecord {
        username = username == null || username.isBlank() ? "anonymous" : username.trim();
        clientIp = normalizeClientIp(clientIp);
        action = action == null ? "" : action.trim();
        target = target == null ? "" : target.trim();
        details = details == null ? "" : truncate(details, MAX_DETAILS_LENGTH);
    }

    /**
     * 兼容旧 5 参构造器：客户端 IP 置空串（旧调用点无需立即修改）。
     *
     * @param timestampEpochMs 时间
     * @param username         操作者
     * @param action           动作
     * @param target           对象
     * @param details          详情
     */
    public AuditLogRecord(long timestampEpochMs, String username, String action,
                          String target, String details) {
        this(timestampEpochMs, username, "", action, target, details);
    }

    private static String normalizeClientIp(String value) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        return trimmed.length() <= MAX_CLIENT_IP_LENGTH
                ? trimmed : trimmed.substring(0, MAX_CLIENT_IP_LENGTH);
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }
}