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
 * 系统运行状态：供设置页“系统状态”板块 3 秒局部轮询使用。
 * <p>负载、内存等“不可用”场景统一返回 -1，由前端展示为 N/A。</p>
 */
public record SystemInfoDto(
        long uptimeMillis,
        int threadCount,
        double load1,
        double load5,
        double load15,
        long heapUsedBytes,
        long heapMaxBytes,
        long stackUsedBytes,
        long directUsedBytes,
        long directMaxBytes,
        long youngGcCount,
        long oldGcCount,
        long youngGcTimeMs,
        long oldGcTimeMs,
        long recentGcPauseMs,
        long totalGcTimeMs,
        String osName,
        String osVersion,
        String osArch,
        String javaVersion
) {
}