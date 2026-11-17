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
 * 协议内核：dnsjava 编解码（DnsjavaCodec）、响应工厂（NOERROR/NXDOMAIN/REFUSED、
 * A/AAAA/CNAME 记录）、贯穿对象 DnsExchange 与域名工具。
 * 依赖 dns-server-api 与 dnsjava，不依赖代理/过滤等上层模块。
 */
package com.example.dns.core;