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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link RetentionMillis} 时间字符串 → 毫秒转换的准确性测试，
 * 覆盖全部下拉预设、自定义小时/天、大小写与非法输入。
 */
class RetentionMillisTest {

    private static final long HOUR = 3_600_000L;
    private static final long DAY = 24 * HOUR;

    @Test
    @DisplayName("预设值精确换算：1h/6h/12h/1d/7d/30d/90d/180d")
    void presetsConvertToExactMillis() {
        assertEquals(1 * HOUR, RetentionMillis.parseToMillis("1h"));
        assertEquals(6 * HOUR, RetentionMillis.parseToMillis("6h"));
        assertEquals(12 * HOUR, RetentionMillis.parseToMillis("12h"));
        assertEquals(1 * DAY, RetentionMillis.parseToMillis("1d"));
        assertEquals(7 * DAY, RetentionMillis.parseToMillis("7d"));
        assertEquals(30 * DAY, RetentionMillis.parseToMillis("30d"));
        assertEquals(90 * DAY, RetentionMillis.parseToMillis("90d"));
        assertEquals(180 * DAY, RetentionMillis.parseToMillis("180d"));
    }

    @Test
    @DisplayName("自定义时长（如 36h、3d）按同一语法解析；大小写与空白容错")
    void customValuesAndNormalization() {
        assertEquals(36 * HOUR, RetentionMillis.parseToMillis("36h"));
        assertEquals(3 * DAY, RetentionMillis.parseToMillis("3d"));
        assertEquals(36 * HOUR, RetentionMillis.parseToMillis(" 36H "));
        assertEquals(3 * DAY, RetentionMillis.parseToMillis("3D"));
    }

    @Test
    @DisplayName("非法输入全部返回 INVALID：null/空/0/负数/小数/无单位/超长数字/越界")
    void invalidValuesReturnMinusOne() {
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis(null));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis(""));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("  "));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("0h"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("-3d"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("1.5h"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("24"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("h"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("1w"));
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("01h"));
        // 越界：超过 MAX_HOURS（87600 小时）按非法
        assertEquals(RetentionMillis.INVALID, RetentionMillis.parseToMillis("87601h"));
        assertEquals(RetentionMillis.MAX_HOURS * HOUR,
                RetentionMillis.parseToMillis("87600h"));
    }

    @Test
    @DisplayName("isValid 与 parseToMillis 判定一致；parseOrDefault 非法时回退默认")
    void validationAndFallback() {
        assertTrue(RetentionMillis.isValid("7d"));
        assertFalse(RetentionMillis.isValid("seven"));
        assertEquals(30 * DAY, RetentionMillis.parseOrDefault(null, "30d"));
        assertEquals(30 * DAY, RetentionMillis.parseOrDefault("bogus", "30d"));
        assertEquals(2 * HOUR, RetentionMillis.parseOrDefault("2h", "30d"));
        // 默认值本身非法时按 7d 兜底
        assertEquals(7 * DAY, RetentionMillis.parseOrDefault("bogus", "bogus"));
    }

    @Test
    @DisplayName("StorageConfig 新增三个保留项：默认值、trim 与旧构造器兼容")
    void storageConfigDefaultsAndCompat() {
        DnsConfig.StorageConfig legacy = new DnsConfig.StorageConfig("data");
        assertEquals("data", legacy.dataDir());
        assertEquals("30d", legacy.statisticsRetention());
        assertEquals("7d", legacy.queryLogRetention());
        assertEquals("90d", legacy.auditLogRetention());

        DnsConfig.StorageConfig custom =
                new DnsConfig.StorageConfig("data", " 12h ", " 1h ", "36h");
        assertEquals("12h", custom.statisticsRetention());
        assertEquals("1h", custom.queryLogRetention());
        assertEquals("36h", custom.auditLogRetention());
        assertTrue(RetentionMillis.isValid(custom.queryLogRetention()));
    }

    @Test
    @DisplayName("toTree 序列化包含三个保留字段；ConfigValidator 拒绝非法时长")
    void treeAndValidationWiring() {
        DnsConfig config = DnsConfig.defaults();
        @SuppressWarnings("unchecked")
        java.util.Map<String, Object> tree = (java.util.Map<String, Object>)
                config.toTree().get("storage");
        assertEquals("30d", tree.get("statisticsRetention"));
        assertEquals("7d", tree.get("queryLogRetention"));
        assertEquals("90d", tree.get("auditLogRetention"));

        DnsConfig broken = new DnsConfig(
                config.server(),
                new DnsConfig.StorageConfig("data", "1x", "7d", "90d"),
                config.upstreams(), config.upstream(), config.filter(), config.cache(),
                config.logging(), config.web(), config.yianlink(), config.plugins());
        boolean flagged = broken.validate().stream()
                .anyMatch(error -> error.path().equals("storage.statisticsRetention"));
        assertTrue(flagged, "非法保留时长应产生校验错误");
    }
}