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

import java.util.List;
import java.util.Map;

/**
 * PUT /api/config 响应：applied 为 false 时 errors 携带 ConfigError 明细且配置保持不变（原子性）。
 */
public record ConfigUpdateResponse(boolean applied, List<ValidationError> errors, Map<String, Object> config) {

    public ConfigUpdateResponse {
        errors = errors == null ? List.of() : List.copyOf(errors);
        config = config == null ? Map.of() : Map.copyOf(config);
    }

    public static ConfigUpdateResponse ok(Map<String, Object> config) {
        return new ConfigUpdateResponse(true, List.of(), config);
    }

    public static ConfigUpdateResponse failed(List<ValidationError> errors) {
        return new ConfigUpdateResponse(false, errors, Map.of());
    }
}