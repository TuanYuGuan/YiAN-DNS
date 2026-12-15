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

package com.example.dns.web.auth;

import java.util.Locale;

/**
 * 资源面权限档位（单调递增，可比较强弱）。
 * <ul>
 *   <li>{@link #NONE}：无权限；</li>
 *   <li>{@link #READ}：只读（查看该面）；</li>
 *   <li>{@link #WRITE}：读写（查看 + 修改）；</li>
 *   <li>{@link #EXECUTE}：高危执行（仅系统操作：重启/关闭）。</li>
 * </ul>
 * 系统操作用独立 {@link #EXECUTE} 位（不复用 WRITE），语义上区别于普通读写。
 */
public enum Permission {

    NONE(0, "无"),
    READ(1, "只读"),
    WRITE(2, "读写"),
    EXECUTE(3, "执行");

    private final int level;
    private final String label;

    Permission(int level, String label) {
        this.level = level;
        this.label = label;
    }

    public int level() {
        return level;
    }

    public String label() {
        return label;
    }

    /** 当前档位是否满足所需档位（等级 ≥ 所需）。 */
    public boolean satisfies(Permission required) {
        return this.level >= (required == null ? READ.level : required.level);
    }

    /** 宽松解析：null/未知一律 NONE（最小权限，绝不因脏数据放大权限）。 */
    public static Permission parse(String value) {
        if (value == null) {
            return NONE;
        }
        String v = value.trim().toUpperCase(Locale.ROOT);
        for (Permission p : values()) {
            if (p.name().equals(v)) {
                return p;
            }
        }
        return NONE;
    }

    /** 是否为合法档位名（保存覆盖时校验）。 */
    public static boolean isValid(String value) {
        if (value == null) {
            return false;
        }
        String v = value.trim().toUpperCase(Locale.ROOT);
        for (Permission p : values()) {
            if (p.name().equals(v)) {
                return true;
            }
        }
        return false;
    }
}