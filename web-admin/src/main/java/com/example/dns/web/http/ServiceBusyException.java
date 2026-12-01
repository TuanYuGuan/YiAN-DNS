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

package com.example.dns.web.http;

/**
 * Zone 写锁竞争超时（{@code tryLock} 3 秒未获取到锁）：
 * 某写线程因磁盘 I/O 卡死或写操作洪峰堆积时快速失败降级，
 * 绝不让后续写请求无限期排队导致管理面全线假死。
 *
 * <p>由 {@code ZoneController}/{@code DdnsController} 捕获映射为
 * {@code 503 SERVICE_BUSY}；漏 catch 时由 {@link HttpRouter} 全局兜底同样映射 503。</p>
 */
public class ServiceBusyException extends RuntimeException {

    public ServiceBusyException(String message) {
        super(message);
    }
}
