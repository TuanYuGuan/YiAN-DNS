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

package com.example.dns.upstream.transport;

import java.io.IOException;
import java.time.Duration;

/**
 * 上游传输通道：一次 exchange 完成"发送原始查询报文 → 收到原始应答报文"。
 * 实现为同步阻塞式，由调用方的虚拟线程承载并发。
 */
public interface UpstreamTransport extends AutoCloseable {

    /** 上游标识（host:port），用于日志与 DnsResponse.upstreamAddress。 */
    String authority();

    /**
     * 向上游发送查询并等待应答。
     *
     * @param query   原始 DNS 查询 wire 格式报文
     * @param timeout 本次交互总超时
     * @return 原始 DNS 应答 wire 格式报文
     * @throws IOException 网络失败或超时（超时抛 SocketTimeoutException）
     */
    byte[] exchange(byte[] query, Duration timeout) throws IOException;

    @Override
    void close();
}