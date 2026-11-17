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
 * 过滤引擎（类 AdGuard Home）：域名黑白名单、通配符、正则、Adblock 语法解析，
 * 规则组与优先级、NXDOMAIN/自定义 IP/CNAME 重写、按用户档案选择名单。
 * 匹配索引为倒排域名后缀树 + 正则兜底，构建后不可变、查询无锁。依赖 dns-server-api、dns-core。
 */
package com.example.dns.filter;