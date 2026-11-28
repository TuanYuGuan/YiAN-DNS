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

import java.util.Locale;

/**
 * 日志分页查询条件（四个日志表共用）。
 *
 * <p>参数归一化集中在紧凑构造器：非法 limit/offset 回退默认值，from/to 倒挂时自动交换。
 * 关键字最长 128 字符，避免超长 LIKE 模式拖慢 SQLite。</p>
 *
 * <p>{@code status}/{@code reason} 为解析日志（{@code query_logs}）专用的展示层推导列
 * 过滤键（与 REST 参数名严格一致）：status 取 {@code BLOCKED/PROCESSED/ERROR}，
 * reason 取 {@link QueryLogReason} 枚举键（如 {@code UPSTREAM/CACHE/FILTER}）。
 * 两者均由 {@link QueryLogDao} 反译为 SQL 谓词实现物理分页内过滤，
 * 四表综合日志 DAO 不读取这两个字段（传值不生效、无害）。</p>
 *
 * @param fromEpochMs 起始时间（含），0 表示不限制
 * @param toEpochMs   结束时间（含），{@link Long#MAX_VALUE} 表示不限制
 * @param keyword     关键字（对日志文本列做 LIKE 匹配），空串表示不过滤
 * @param limit       每页条数，默认 50，硬上限 500
 * @param offset      偏移条数，负数归零
 * @param status      解析日志状态过滤键（BLOCKED/PROCESSED/ERROR），空串表示不过滤
 * @param reason      解析日志原因过滤键（QueryLogReason 枚举键），空串表示不过滤
 */
public record LogQuery(long fromEpochMs,
                       long toEpochMs,
                       String keyword,
                       int limit,
                       int offset,
                       String status,
                       String reason) {

    /** 管理页面每次拉取条数（后端分页，禁止一次性加载全表）。 */
    public static final int DEFAULT_LIMIT = 50;
    /** 单次查询硬上限：防止误用 limit=999999 把管理面拖死。 */
    public static final int MAX_LIMIT = 500;
    /** 关键字长度上限。 */
    public static final int MAX_KEYWORD_LENGTH = 128;

    public LogQuery {
        keyword = keyword == null ? "" : keyword.trim();
        if (keyword.length() > MAX_KEYWORD_LENGTH) {
            keyword = keyword.substring(0, MAX_KEYWORD_LENGTH);
        }
        if (limit <= 0) {
            limit = DEFAULT_LIMIT;
        }
        if (limit > MAX_LIMIT) {
            limit = MAX_LIMIT;
        }
        if (offset < 0) {
            offset = 0;
        }
        if (fromEpochMs < 0) {
            fromEpochMs = 0;
        }
        if (toEpochMs <= 0) {
            toEpochMs = Long.MAX_VALUE;
        }
        if (toEpochMs < fromEpochMs) {
            long swap = fromEpochMs;
            fromEpochMs = toEpochMs;
            toEpochMs = swap;
        }
        // 解析日志推导列过滤键：归一为大写枚举键；空/无效值由 REST 层校验，
        // DAO 侧空串一律视为「不过滤」，故这里只做 trim + 大写归一
        status = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
        reason = reason == null ? "" : reason.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * 五参兼容构造器（既有调用点/四表查询继续可用）：解析日志推导列过滤键缺省不过滤。
     *
     * @param fromEpochMs 起始时间（含），0 表示不限制
     * @param toEpochMs   结束时间（含），{@link Long#MAX_VALUE} 表示不限制
     * @param keyword     关键字，空串表示不过滤
     * @param limit       每页条数
     * @param offset      偏移条数
     */
    public LogQuery(long fromEpochMs, long toEpochMs, String keyword, int limit, int offset) {
        this(fromEpochMs, toEpochMs, keyword, limit, offset, "", "");
    }

    /**
     * 仅按时间倒序取首页（测试/诊断便捷构造）。
     *
     * @param limit 条数
     * @return 无过滤条件
     */
    public static LogQuery latest(int limit) {
        return new LogQuery(0L, Long.MAX_VALUE, "", limit, 0);
    }

    /** 是否设置了起始时间。 */
    public boolean hasFrom() {
        return fromEpochMs > 0L;
    }

    /** 是否设置了结束时间。 */
    public boolean hasTo() {
        return toEpochMs != Long.MAX_VALUE;
    }

    /** 是否设置了关键字。 */
    public boolean hasKeyword() {
        return !keyword.isEmpty();
    }

    /** 是否设置了状态过滤键（解析日志 query_logs 专用）。 */
    public boolean hasStatus() {
        return !status.isEmpty();
    }

    /** 是否设置了原因过滤键（解析日志 query_logs 专用）。 */
    public boolean hasReason() {
        return !reason.isEmpty();
    }
}