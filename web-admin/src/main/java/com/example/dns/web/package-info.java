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

/**
 * Web 管理面（阶段 9）：JDK HttpServer + 虚拟线程执行器，REST API + Bearer 鉴权 + 静态仪表盘草案。
 * 与 DNS 数据面端口分离（独立端口/线程池）；管理面故障不影响查询路径。
 * 子包：auth（PBKDF2 + token 会话）、controller（7 组 REST 端点）、dto、http（路由/JSON）。
 */
package com.example.dns.web;