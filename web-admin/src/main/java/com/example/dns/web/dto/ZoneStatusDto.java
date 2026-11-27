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
 * 本地 Zone 状态响应。
 *
 * @param views         视图对象（default 在前，其后为网段视图）；id 为物理目录名，displayName 为 UI 展示名
 * @param zones         全部权威区（每个视图内的 zone 汇总）
 * @param watcherActive 目录热更新监听是否已启动
 */
public record ZoneStatusDto(List<ViewItem> views, List<ZoneItem> zones, boolean watcherActive) {

    public ZoneStatusDto {
        views = views == null ? List.of() : List.copyOf(views);
        zones = zones == null ? List.of() : List.copyOf(zones);
    }

    /**
     * 视图对象。
     *
     * @param id          物理目录名（default / v4_... / v6_...），不可变
     * @param displayName UI 展示名称；未自定义时 default 为“默认视图”，网段视图为目录 ID
     */
    public record ViewItem(String id, String displayName) {
    }

    /**
     * 单个权威区。
     *
     * @param name        区名（小写无尾点，如 example.com）
     * @param view        所属视图的物理目录名（default / v4_... / v6_...）
     * @param records     去重后的记录条数
     * @param lastUpdated 源文件最后修改时间（epoch 毫秒）；未知时为快照加载时间
     */
    public record ZoneItem(String name, String view, int records, long lastUpdated) {
    }
}