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

package com.example.dns.web.dto;

/**
 * 远程规则源状态。
 *
 * @param name               列表名称
 * @param ruleCount          上次成功加载的规则条数
 * @param status             pending / downloading / ok / cached / error / paused
 * @param lastError          最近错误或构建告警
 * @param lastSuccessEpochMs 最近成功下载时间（0 表示尚未成功）
 */
public record RuleSourceDto(String id, String name, String url, String group,
                            int intervalSeconds, boolean enabled, int ruleCount,
                            String status, String lastError, long lastSuccessEpochMs) {
}