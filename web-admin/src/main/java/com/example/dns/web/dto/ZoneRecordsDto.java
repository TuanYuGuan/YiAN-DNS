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

/**
 * 某个 Zone 的全部记录。
 *
 * @param zoneName 区名
 * @param view     所属视图目录
 * @param records  记录列表（不可变）
 * @param warnings 坏行警告（解析失败已跳过的记录描述，如外部导入的超长 TXT）；
 *                 空列表表示全部记录均正常解析。警告只提示、不阻断——
 *                 Zone 的读写接口绝不因个别毒化记录整体瘫痪
 */
public record ZoneRecordsDto(String zoneName, String view,
                             List<ZoneRecordDto> records, List<String> warnings) {

    public ZoneRecordsDto {
        records = records == null ? List.of() : List.copyOf(records);
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }

    /** 兼容旧调用方：无警告的记录集。 */
    public ZoneRecordsDto(String zoneName, String view, List<ZoneRecordDto> records) {
        this(zoneName, view, records, List.of());
    }
}