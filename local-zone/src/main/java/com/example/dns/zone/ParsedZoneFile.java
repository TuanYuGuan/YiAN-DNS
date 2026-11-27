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

package com.example.dns.zone;

import java.util.List;

/**
 * 单个 BIND {@code .zone} 文件的解析结果（不可变）。
 *
 * @param zoneName 权威区名（SOA owner 优先，否则由文件名推导），小写无尾点；无法确定时为空串
 * @param records  已通过归属校验的记录（不可变）
 * @param problems 解析过程中的告警/错误（不可变）；非空不代表整体失败
 * @param lastModifiedEpochMs 源文件最后修改时间（epoch 毫秒）；不可用时为 0
 */
public record ParsedZoneFile(String zoneName, List<ZoneRecord> records,
                             List<String> problems, long lastModifiedEpochMs) {

    public ParsedZoneFile {
        zoneName = zoneName == null ? "" : zoneName;
        records = records == null ? List.of() : List.copyOf(records);
        problems = problems == null ? List.of() : List.copyOf(problems);
        if (lastModifiedEpochMs < 0) {
            lastModifiedEpochMs = 0;
        }
    }

    /** 兼容既有调用点：未提供文件修改时间。 */
    public ParsedZoneFile(String zoneName, List<ZoneRecord> records, List<String> problems) {
        this(zoneName, records, problems, 0);
    }

    /** 是否解析出可用的权威区（区名非空且有至少一条记录）。 */
    public boolean usable() {
        return !zoneName.isEmpty() && !records.isEmpty();
    }
}