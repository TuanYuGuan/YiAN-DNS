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

import com.example.dns.config.ConfigError;

import java.util.ArrayList;
import java.util.List;

/**
 * 字段级校验错误 DTO；提供 ConfigError ↔ ValidationError 互转。
 */
public record ValidationError(String path, String message) {

    public static List<ValidationError> fromConfigErrors(List<ConfigError> errors) {
        List<ValidationError> result = new ArrayList<>(errors.size());
        for (ConfigError error : errors) {
            result.add(new ValidationError(error.path(), error.message()));
        }
        return List.copyOf(result);
    }
}