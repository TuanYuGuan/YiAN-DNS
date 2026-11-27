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
 * 一条错误日志（Error Log）。
 *
 * <p>只保存表格需要的四个核心字段，消息在构造时截断到
 * {@value #MAX_MESSAGE_LENGTH} 字符，避免异常堆栈/大 payload 撑爆 SQLite。</p>
 *
 * @param timestampEpochMs 事件时间（epoch 毫秒）
 * @param level            等级（WARN/ERROR/FATAL）
 * @param exceptionClass   异常类名（可为空串，如业务错误码场景）
 * @param message          错误信息（已截断）
 */
public record ErrorLogRecord(long timestampEpochMs,
                             String level,
                             String exceptionClass,
                             String message) {

    /** 消息落库长度上限（字符）。 */
    public static final int MAX_MESSAGE_LENGTH = 2_048;
    /** 异常类名长度上限（字符）。 */
    public static final int MAX_EXCEPTION_CLASS_LENGTH = 256;

    public ErrorLogRecord {
        level = level == null || level.isBlank() ? LogLevel.ERROR.name() : level.trim();
        exceptionClass = truncate(exceptionClass, MAX_EXCEPTION_CLASS_LENGTH);
        message = truncate(message, MAX_MESSAGE_LENGTH);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        return trimmed.length() <= max ? trimmed : trimmed.substring(0, max) + "...";
    }
}