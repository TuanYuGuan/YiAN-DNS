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

package com.example.dns.web.system;

import com.example.dns.web.dto.SystemInfoDto;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemInfoSamplerTest {

    @Test
    void snapshotReportsUptimeThreadsAndHeap() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertTrue(info.uptimeMillis() > 0, "运行时间应大于 0");
        assertTrue(info.threadCount() > 0, "线程数应大于 0");
        assertTrue(info.heapUsedBytes() > 0, "堆内存应大于 0");
        assertTrue(info.heapMaxBytes() > 0, "堆上限应可读");
        assertTrue(info.stackUsedBytes() >= info.threadCount(), "栈内存按线程栈估算");
        assertTrue(info.directUsedBytes() >= 0, "直接内存不应为负");
    }

    @Test
    void gcStatisticsAreNonNegative() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertTrue(info.youngGcCount() >= 0);
        assertTrue(info.oldGcCount() >= 0);
        assertTrue(info.youngGcTimeMs() >= 0);
        assertTrue(info.oldGcTimeMs() >= 0);
        assertEquals(info.youngGcTimeMs() + info.oldGcTimeMs(), info.totalGcTimeMs());
        assertTrue(info.recentGcPauseMs() >= 0);
    }

    @Test
    void systemAndJavaRuntimePropertiesAreReported() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertFalse(info.osName().isBlank(), "系统名称不应为空");
        assertFalse(info.osArch().isBlank(), "系统架构不应为空");
        assertFalse(info.osVersion().isBlank(), "系统版本不应为空");

        String[] lines = info.javaVersion().split("\n", -1);
        assertEquals(3, lines.length, "Java 版本必须为三行");
        assertTrue(lines[0].startsWith("openjdk version \""), "首行应为 openjdk version");
        assertTrue(lines[1].contains("Runtime"), "第二行应为运行时环境");
        assertTrue(lines[2].contains("Server VM") || lines[2].contains("VM"), "第三行应为虚拟机信息");
    }

    @Test
    void loadValuesAreEitherAvailableOrMarkedUnavailable() {
        SystemInfoSampler sampler = new SystemInfoSampler();
        SystemInfoDto first = sampler.snapshot();
        SystemInfoDto second = sampler.snapshot();
        if (first.load1() < 0) {
            assertTrue(second.load1() < 0 && second.load5() < 0 && second.load15() < 0,
                    "负载不可用时三项应同为 -1");
        } else {
            assertFalse(first.load5() < 0, "负载可用时 Load5 不应为 N/A");
            assertFalse(first.load15() < 0, "负载可用时 Load15 不应为 N/A");
        }
    }

    @Test
    void releaseCodenameFollowsCoverageRange() {
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.0.0"));
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.0.4-Beta1"));
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.0-Beta1"), "1.1.0-Beta1 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.0-RC2"), "1.1.0-RC2 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5-Beta1"), "1.1.5-Beta1 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.1.5-Beta2"), "1.1.5-Beta2 仍在代号区间");
        assertEquals("Marhaba", SystemInfoSampler.releaseCodename("1.2.20"));
        assertEquals("", SystemInfoSampler.releaseCodename("1.2.21"), "超出 1.0.0→1.2.20 区间无代号");
        assertEquals("", SystemInfoSampler.releaseCodename("2.0.0"));
        assertEquals("", SystemInfoSampler.releaseCodename(""));
        assertEquals("", SystemInfoSampler.releaseCodename("development"), "非语义版本无代号");
    }

    @Test
    void snapshotReportsVersionAndCodename() {
        SystemInfoDto info = new SystemInfoSampler().snapshot();
        assertNotNull(info.version(), "version 字段必须存在");
        assertNotNull(info.codename(), "codename 字段必须存在");
        if (info.version().isBlank()) {
            assertTrue(info.codename().isBlank(), "classes 运行（无 manifest）时两者应同时为空串");
        } else {
            assertFalse(info.codename().isBlank(),
                    "1.0.x 处于代号覆盖区间，codename 必须与版本号同时给出: " + info.version());
        }
    }
}