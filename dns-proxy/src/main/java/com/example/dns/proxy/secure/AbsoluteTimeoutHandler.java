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

import com.example.dns.proxy.ConnectionGuard;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import java.net.InetSocketAddress;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * 绝对存活时间守卫（Slowloris 防御核心，仅 Netty 入口使用）：
 * {@code IdleStateHandler} 只监控"空闲时间"——攻击者每 25 秒发 1 个字节即可无限
 * 续命；本 handler 引入<b>绝对时限</b>：连接建立（或收到上一条完整请求后）开启一个
 * {@code server.maxRequestTime}（默认 10 秒）窗口，窗口内必须收齐完整的
 * 「长度前缀 + Payload」，否则强制 {@code ctx.close()}。
 *
 * <p><b>帧间最大允许间隔（MiMO 二阶修复：堵死 Keep-Alive 帧间空洞）：</b>
 * 旧实现在收到 {@link #REQUEST_COMPLETE_EVENT} 后直接取消超时任务，连接退化为纯
 * {@code IdleStateHandler} 空闲语义——攻击者查询完成后每 25 秒发 1 字节即可无限
 * 保活（红队 PoC 实测帧间空洞 90.4s 存活）。现在请求处理完成后任务<b>不再取消</b>，
 * 而是重置为「帧间最大允许间隔」（默认 {@value #DEFAULT_FRAME_GAP_MILLIS} 毫秒）：
 * 响应写出后必须在该间隔内送出下一个完整帧，否则强制断开。只有连接进入关闭流程
 * （channelInactive/exceptionCaught）才真正取消定时任务。</p>
 *
 * <p>实现约束（任务红线）：</p>
 * <ul>
 *   <li>使用 Netty 原生 {@code ctx.executor().schedule()} 延时任务，
 *       绝不 Thread.sleep 轮询查超时；</li>
 *   <li>本 handler 必须放在 {@code LengthFieldBasedFrameDecoder} 之后——半截字节
 *       不会传播为完整帧，因此不重置窗口，只有"完整报文读齐"才续命/切换窗口
 *       （帧间窗口内半截字节同样不可见，到点必断，不存在"以帧开头续命"的路径）；</li>
 *   <li>动态挂载支持（DoH HTTP/1.1 在 ALPN 协商完成后挂载）：{@code handlerAdded}
 *       时若连接已 active 则立即进入绝对窗口——挂载点在 TLS/ALPN 握手之后，
 *       弱网下的正常握手绝不被误杀；</li>
 *   <li>与 {@link ConnectionGuard} 联动：channelActive 准入失败时不向下游传播
 *       active 事件（下游连接计数不登记），拒绝连接直接 close；channelInactive
 *       配对 release 并精确清理计数桶。</li>
 * </ul>
 */
public final class AbsoluteTimeoutHandler extends ChannelInboundHandlerAdapter {

    /**
     * "请求处理完成"事件：由帧处理 handler（如 DoTQueryHandler）在响应写出后经
     * {@code pipeline().fireUserEventTriggered(REQUEST_COMPLETE_EVENT)}（须在 IO 线程）
     * 触发。本 handler 收到后将超时任务重置为「帧间最大允许间隔」——响应写出后
     * 必须在该间隔内送出下一个完整帧，否则连接被强制断开（Keep-Alive 复用不受
     * maxRequestTime 绝对时限误杀，但帧间静默/字节滴漏不再能保活）。
     */
    public static final Object REQUEST_COMPLETE_EVENT = new Object();

    /** 帧间最大允许间隔（毫秒）：响应写出后到下一个完整帧之间的静默上限。 */
    public static final long DEFAULT_FRAME_GAP_MILLIS = 5_000L;

    private final String protocol;
    private final long maxRequestMillis;
    /** 帧间最大允许间隔（毫秒）：REQUEST_COMPLETE 后切换到该窗口。 */
    private final long frameGapMillis;
    private final ConnectionGuard guard;
    private ScheduledFuture<?> killTask;
    /** 准入是否成功：失败路径不向下游传播 active，也不需要 release。 */
    private boolean accepted;
    private String clientIp;

    public AbsoluteTimeoutHandler(String protocol, long maxRequestMillis, ConnectionGuard guard) {
        this(protocol, maxRequestMillis, DEFAULT_FRAME_GAP_MILLIS, guard);
    }

    /**
     * 全参构造器（帧间间隔可注入，测试用）。
     *
     * @param protocol        传输标识（DoT/DoH-H1），用于日志与指标
     * @param maxRequestMillis 单请求绝对存活时间（毫秒）
     * @param frameGapMillis  帧间最大允许间隔（毫秒），REQUEST_COMPLETE 后生效
     * @param guard           连接准入闸门；null 时跳过频控（DoH HTTP/1.1 由上游
     *                        ConnectionTrackingHandler 统一准入，传 null 防重复计数）
     */
    public AbsoluteTimeoutHandler(String protocol, long maxRequestMillis,
                                  long frameGapMillis, ConnectionGuard guard) {
        this.protocol = protocol;
        this.maxRequestMillis = maxRequestMillis;
        this.frameGapMillis = frameGapMillis;
        this.guard = guard;
    }

    /**
     * 动态挂载支持：DoH HTTP/1.1 分支在 ALPN 协商完成后才把本 handler 加入
     * pipeline（此时 channelActive 已发生过），必须在这里启动绝对窗口。
     * DoT 静态挂载时 channel 尚未 active，本方法为空操作（由 channelActive 启动）。
     * scheduleKill 先 cancel 再 schedule，两条路径天然幂等。
     */
    @Override
    public void handlerAdded(ChannelHandlerContext ctx) throws Exception {
        if (ctx.channel().isActive()) {
            scheduleKill(ctx, maxRequestMillis);
        }
        super.handlerAdded(ctx);
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) throws Exception {
        if (ctx.channel().remoteAddress() instanceof InetSocketAddress address) {
            clientIp = address.getAddress().getHostAddress();
        }
        if (guard != null) {
            if (!guard.tryAccept(clientIp == null ? "unknown" : clientIp, protocol)) {
                ctx.close();
                return;
            }
            accepted = true;
        }
        scheduleKill(ctx, maxRequestMillis);
        super.channelActive(ctx);
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        // 完整帧（长度前缀 + payload）已收齐：重置为 REQUEST 绝对窗口（pipelining
        // 多帧时每帧都获得独立的绝对时限）——半截字节不会到达这里，不提供任何续命路径
        scheduleKill(ctx, maxRequestMillis);
        super.channelRead(ctx, msg);
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
        if (evt == REQUEST_COMPLETE_EVENT) {
            // MiMO 二阶修复：请求处理完成后绝不取消守卫（旧实现取消后连接退化为
            // 纯空闲语义，帧间每 25 秒 1 字节即可无限保活）——重置为「帧间最大
            // 允许间隔」窗口，间隔内必须送出下一个完整帧，否则强制断开
            scheduleKill(ctx, frameGapMillis);
            return;
        }
        super.userEventTriggered(ctx, evt);
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) throws Exception {
        // 唯一的真正取消点：连接已进入关闭流程
        cancelKill();
        if (accepted && guard != null) {
            guard.release(clientIp);
            accepted = false;
        }
        super.channelInactive(ctx);
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        // 连接异常（含对端 RST）：关闭后 channelInactive 负责取消任务与释放计数
        ctx.close();
    }

    /** 开启（或重置）本连接的超时窗口：Netty 原生 schedule，非 sleep 轮询。 */
    private void scheduleKill(ChannelHandlerContext ctx, long delayMillis) {
        cancelKill();
        killTask = ctx.executor().schedule(() -> kill(ctx, delayMillis), delayMillis,
                TimeUnit.MILLISECONDS);
    }

    private void cancelKill() {
        if (killTask != null) {
            killTask.cancel(false);
            killTask = null;
        }
    }

    /**
     * 超时窗口命中：REQUEST 窗口命中 = "连了不发/发了半截"（Slowloris 本体）；
     * 帧间窗口命中 = "Keep-Alive 阶段字节滴漏保活"（MiMO 帧间空洞）。
     * 两者均暴力切断并计入慢速攻击指标。
     */
    private void kill(ChannelHandlerContext ctx, long windowMillis) {
        String phase = windowMillis == frameGapMillis ? "帧间静默超时" : "绝对超时";
        if (guard != null) {
            guard.slowlorisKilled(clientIp, protocol,
                    windowMillis / 1000 + " 秒内未收到完整请求（" + phase + "）");
        }
        ctx.close();
    }
}
