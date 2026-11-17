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

package com.example.dns.proxy.secure;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.SslHandshakeCompletionEvent;

import javax.net.ssl.SSLSession;

/**
 * TLS 握手结果观测：握手失败（含 ALPN 无交集、证书/协议不匹配、握手超时）记录 WARN 后关闭连接，
 * 避免连接被静默丢弃导致运维无法定位。SslHandler 必须位于本 handler 之前。
 * 握手成功后立即失效服务端会话，配合 SslContextBuilder 的最小会话缓存与关闭的
 * TLS1.3 session ticket，使客户端无法通过 session id / ticket 复用会话。
 */
final class TlsHandshakeLogger extends ChannelInboundHandlerAdapter {

    private final String transport;

    TlsHandshakeLogger(String transport) {
        this.transport = transport;
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
        if (evt instanceof SslHandshakeCompletionEvent event) {
            if (!event.isSuccess()) {
                SecureTransportLog.connectionIssue(transport, ctx.channel(), event.cause());
                ctx.close();
                return;
            }
            invalidateServerSession(ctx);
        }
        super.userEventTriggered(ctx, evt);
    }

    /** 服务端会话一旦握手完成即失效并移出缓存，后续客户端携带旧 session id 只能走完整握手。 */
    private static void invalidateServerSession(ChannelHandlerContext ctx) {
        SslHandler sslHandler = ctx.pipeline().get(SslHandler.class);
        if (sslHandler == null) {
            return;
        }
        SSLSession session = sslHandler.engine().getSession();
        if (session != null) {
            session.invalidate();
        }
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        SecureTransportLog.connectionIssue(transport, ctx.channel(), cause);
        ctx.close();
    }
}