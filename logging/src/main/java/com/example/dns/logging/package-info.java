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
 * 查询日志模块：查询路径只做无锁统计+有界入队（零阻塞），虚拟线程写线程异步落盘。
 * 存储方案：JSONL 按天轮转文件（默认）/ 纯内存队列，QueryLogStore 接口可扩展 H2/SQLite。
 * 内置 24 小时时间桶统计（请求量/拦截量/热门域名）与最近条目环形缓冲。不依赖其他内部模块。
 */
package com.example.dns.logging;