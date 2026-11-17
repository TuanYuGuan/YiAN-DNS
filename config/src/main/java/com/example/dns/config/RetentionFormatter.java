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

package com.example.dns.config;

import java.util.Locale;

/**
 * 保留时长显示换算：配置统一以小时存储，终端/界面按规则展示——
 * 不足一天按一天显示；1-29 天整数天按"N 天"显示，非整数按"N 天 M 小时"显示；
 * 大于等于 30 天按天显示（非整数天保留一位小数）。
 */
public final class RetentionFormatter {

    private static final int HOURS_PER_DAY = 24;
    private static final int DAY_DISPLAY_THRESHOLD_HOURS = 30 * HOURS_PER_DAY;

    private RetentionFormatter() {
    }

    public static String format(int retentionHours) {
        int hours = Math.max(retentionHours, 1);
        if (hours < HOURS_PER_DAY) {
            return "1 天";
        }
        if (hours >= DAY_DISPLAY_THRESHOLD_HOURS) {
            if (hours % HOURS_PER_DAY == 0) {
                return (hours / HOURS_PER_DAY) + " 天";
            }
            double days = (double) hours / HOURS_PER_DAY;
            return String.format(Locale.ROOT, "%.1f 天", days);
        }
        int days = hours / HOURS_PER_DAY;
        int restHours = hours % HOURS_PER_DAY;
        if (restHours == 0) {
            return days + " 天";
        }
        return days + " 天 " + restHours + " 小时";
    }
}