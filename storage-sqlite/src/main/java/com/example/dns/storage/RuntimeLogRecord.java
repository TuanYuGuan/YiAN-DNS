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
 * 一条运行日志（Runtime Log）：服务启动/停止、网络监听状态、热更新触发等系统轨迹。
 *
 * @param timestampEpochMs 事件时间（epoch 毫秒）
 * @param eventType        事件类型英文常量（如 {@code SERVICE_STARTED}、{@code FILTER_REBUILD_OK}）
 * @param message          事件描述（截断至 2KB）
 */
public record RuntimeLogRecord(long timestampEpochMs,
                               String eventType,
                               String message) {

    /** 消息落库长度上限（字符）。 */
    public static final int MAX_MESSAGE_LENGTH = 2_048;

    public RuntimeLogRecord {
        eventType = eventType == null || eventType.isBlank() ? "UNKNOWN" : eventType.trim();
        message = message == null ? "" : truncateMessage(message);
    }

    private static String truncateMessage(String value) {
        String trimmed = value.trim();
        return trimmed.length() <= MAX_MESSAGE_LENGTH
                ? trimmed : trimmed.substring(0, MAX_MESSAGE_LENGTH) + "...";
    }
}