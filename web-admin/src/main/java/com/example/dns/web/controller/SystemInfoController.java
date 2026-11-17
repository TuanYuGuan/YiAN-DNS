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

package com.example.dns.web.controller;

import com.example.dns.web.http.HttpRouter;
import com.example.dns.web.system.SystemInfoSampler;
import com.sun.net.httpserver.HttpExchange;

import java.util.Map;

/**
 * 系统信息 API：GET /api/system/info——运行时间、线程数、系统负载、内存占用与垃圾回收统计。
 * 供设置页“系统状态”板块每 3 秒局部刷新。
 */
public final class SystemInfoController {

    private final SystemInfoSampler sampler = new SystemInfoSampler();

    public void register(HttpRouter router) {
        router.get("/api/system/info", this::info);
    }

    private void info(HttpExchange exchange, Map<String, String> query) throws Exception {
        HttpRouter.respondJson(exchange, 200, sampler.snapshot());
    }
}