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

package com.example.dns.storage;

import java.util.Locale;

/**
 * 解析日志「原因」过滤键（{@code GET /api/v1/logs?type=query&reason=...}）。
 *
 * <p>枚举键与展示层推导逻辑（web-admin 的 {@code QueryLogItemDto.reasonOf}）
 * 严格同构：每个枚举键对应 {@link QueryLogDao#reasonPredicate} 中的一段 SQL 谓词，
 * 过滤结果与列表页「原因」列文案一一对应。键值经 REST 层归一为大写后传入，
 * 前端下拉选项的 value 必须使用这些枚举键（全局唯一）。</p>
 */
public enum QueryLogReason {

    /** 命中拦截规则（blocked=1，含黑名单/自定义拦截）。 */
    FILTER,
    /** 缓存命中（未拦截且 fromCache=1）。 */
    CACHE,
    /** 域名不存在（rcode=NXDOMAIN，未拦截未缓存）。 */
    NXDOMAIN,
    /** 上游异常（SERVFAIL/UPSTREAM_TIMEOUT/UPSTREAM_FAILURE）。 */
    UPSTREAM_ERROR,
    /** 上游拒绝（rcode=REFUSED）。 */
    REFUSED,
    /** 解析异常（FORMERR/NOTIMP/CACHE_ERROR/INTERNAL_ERROR/ERROR）。 */
    PARSE_ERROR,
    /** 上游解析（非上述任何异常分支且 upstream 非空——正常转发解析）。 */
    UPSTREAM,
    /** 本地应答（非异常分支且 upstream 为空——本地生成应答）。 */
    LOCAL;

    /**
     * 解析原因过滤键（大小写不敏感）。
     *
     * @param raw 原始字符串
     * @return 匹配的枚举；null/空串/未知值一律返回 null（由 REST 层决定是否 400）
     */
    public static QueryLogReason parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}