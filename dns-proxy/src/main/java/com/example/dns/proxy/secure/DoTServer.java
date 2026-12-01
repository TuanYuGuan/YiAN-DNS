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

import com.example.dns.config.DnsConfig;
import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.proxy.ConnectionGuard;
import com.example.dns.proxy.DnsGatewayApplication;
import com.example.dns.proxy.ListenBinding;
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.LengthFieldBasedFrameDecoder;
import io.netty.handler.codec.LengthFieldPrepender;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * DoT 服务端（RFC 7858）：TCP + TLS，默认端口 853。
 * TLS 走 Netty {@link SslContextBuilder} + JDK SSLProvider（纯 Java，严禁 tcnative/BoringSSL）；
 * 报文帧格式与明文 TCP 一致（2 字节长度前缀），复用现有 {@link DnsServerHandler} 编解码与查询流水线。
 * TLS 最低版本由 server.tls.minVersion 决定（默认 TLSv1.3，老客户端过渡可降为 TLSv1.2），
 * 且不启用 ALPN：即使客户端在 ClientHello 中携带 ALPN 扩展也忽略，服务端不回应任何应用层协议。
 * 查询处理在虚拟线程执行，不阻塞 Netty IO 线程；空闲连接按超时强制关闭防资源占用。
 */
public final class DoTServer implements SecureDnsServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    private static final int DEFAULT_IDLE_SECONDS = 30;
    private static final String DEFAULT_MIN_TLS_VERSION = "TLSv1.3";

    /**
     * 拒绝日志节流间隔：拒绝计数每递增到 10_000 的整数倍才同步写一条 stderr，
     * 防止洪峰下逐条同步 WARN 把云服务器系统盘 I/O 打满。
     */
    private static final long REJECTED_LOG_INTERVAL = 10_000L;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final int idleSeconds;
    /**
     * 绝对存活时间（秒，{@code server.maxRequestTime}，默认 10）：连接建立后必须在
     * 该时限内收齐完整请求帧，否则强制断开（Slowloris"无限续命"防御核心）。
     */
    private final int maxRequestSeconds;
    /** 连接准入闸门（单 IP/全局并发限流）；null 时跳过频控（测试/嵌入兼容）。 */
    private final ConnectionGuard connectionGuard;
    private final ConnectionsTracker connections;
    private final PredictiveVirtualThreadGuard guard;
    private final String minTlsVersion;
    /** DoT 数据面闸门拒绝累计计数（无锁，跨连接共享，热路径只递增）。 */
    private final AtomicLong rejectedQueries = new AtomicLong();

    private volatile boolean running;
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private Channel serverChannel;
    private ExecutorService queryExecutor;

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, null, DEFAULT_MIN_TLS_VERSION);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, DEFAULT_MIN_TLS_VERSION);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections, String minTlsVersion) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, minTlsVersion, null);
    }

    /** 默认空闲超时 + 预测性闸门。 */
    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections, String minTlsVersion,
                     PredictiveVirtualThreadGuard guard) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, minTlsVersion,
                guard);
    }

    /** Slowloris 防御便捷构造：默认空闲超时 + 绝对存活时间 + 连接准入闸门（生产装配入口）。 */
    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections, String minTlsVersion,
                     PredictiveVirtualThreadGuard guard, int maxRequestSeconds,
                     ConnectionGuard connectionGuard) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, minTlsVersion,
                guard, maxRequestSeconds, connectionGuard);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, idleSeconds, connections, DEFAULT_MIN_TLS_VERSION, null);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections,
                     String minTlsVersion) {
        this(bindAddress, handler, tlsMaterial, idleSeconds, connections, minTlsVersion, null);
    }

    /**
     * 全参构造器：guard 非空时每查询先取得预测性许可再创建虚拟线程；
     * guard 为空时保持原有每任务虚拟线程 executor（测试/嵌入兼容）。
     */
    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections,
                     String minTlsVersion,
                     PredictiveVirtualThreadGuard guard) {
        this(bindAddress, handler, tlsMaterial, idleSeconds, connections, minTlsVersion, guard,
                DnsConfig.ServerConfig.DEFAULT_MAX_REQUEST_TIME_SECONDS, null);
    }

    /**
     * Slowloris 防御全参构造器：在预测性闸门之外启用绝对存活时间守卫与
     * 连接准入闸门（单 IP/全局并发限流），三个参数均可注入便于测试。
     *
     * @param maxRequestSeconds 绝对存活时间（秒）；非正数回退默认 10 秒
     * @param connectionGuard   连接准入闸门；null 时跳过频控
     */
    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections,
                     String minTlsVersion, PredictiveVirtualThreadGuard guard,
                     int maxRequestSeconds, ConnectionGuard connectionGuard) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.idleSeconds = idleSeconds <= 0 ? DEFAULT_IDLE_SECONDS : idleSeconds;
        this.maxRequestSeconds = maxRequestSeconds <= 0
                ? DnsConfig.ServerConfig.DEFAULT_MAX_REQUEST_TIME_SECONDS : maxRequestSeconds;
        this.connectionGuard = connectionGuard;
        this.connections = connections;
        this.guard = guard;
        this.minTlsVersion = TlsPolicy.normalize(
                minTlsVersion == null ? DEFAULT_MIN_TLS_VERSION : minTlsVersion);
    }

    @Override
    public synchronized void start() {
        if (running) {
            throw new IllegalStateException("DoT 服务已启动");
        }
        SslContext sslContext = buildSslContext();
        if (guard == null) {
            queryExecutor = Executors.newThreadPerTaskExecutor(
                    Thread.ofVirtual().name("dns-dot-query-", 0).factory());
        }
        bossGroup = new NioEventLoopGroup(1);
        workerGroup = new NioEventLoopGroup();
        ServerBootstrap bootstrap = new ServerBootstrap()
                .group(bossGroup, workerGroup)
                .channel(NioServerSocketChannel.class)
                .childOption(ChannelOption.SO_KEEPALIVE, true)
                // 显式关闭半关闭：TLS 层统一走 close_notify 关闭，避免 TCP 半关闭引发控制帧写失败/RST
                .childOption(ChannelOption.ALLOW_HALF_CLOSURE, false)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel channel) {
                        channel.pipeline()
                                // SslHandler 必须位于 pipeline 最前端：最先接触 socket 明文字节完成 TLS 握手与加解密
                                .addLast("ssl", TlsPolicy.newServerHandler(sslContext, channel.alloc(), "DoT"))
                                .addLast("tlsLogger", new TlsHandshakeLogger("DoT"))
                                .addLast("idle", new IdleStateHandler(idleSeconds, 0, 0))
                                .addLast("idleCloser", new IdleCloserHandler())
                                .addLast("frameDecoder", new LengthFieldBasedFrameDecoder(
                                        MAX_MESSAGE_LENGTH, 0, 2, 0, 2))
                                .addLast("framePrepender", new LengthFieldPrepender(2))
                                // 绝对存活时间守卫：放在 frameDecoder 之后——只有"完整帧读齐"
                                // 才会触发 channelRead 重置窗口，半截字节不续命（Slowloris 防御）
                                .addLast("absoluteTimeout", new AbsoluteTimeoutHandler("DoT",
                                        maxRequestSeconds * 1000L, connectionGuard))
                                .addLast("dns", new DoTQueryHandler(handler, queryExecutor, connections, guard,
                                rejectedQueries));
                    }
                });
        // IPv6 监听（含 [::] 通配）：Netty NIO 的 ChannelOption 不含 IPV6_V6ONLY
        // （仅 epoll-native 提供，零 native 红线不可用），改用子类 channel 在构造期
        // （bind 之前）对底层 ServerSocket 设置 IPV6_V6ONLY=false 显式达成双栈；
        // OpenJ9 等无该选项的 JDK 跳过，退回 OS 默认语义（Windows/Linux 默认即双栈）。
        if (ListenBinding.isIpv6(bindAddress) && ListenBinding.isV6OnlyOptionSupported()) {
            bootstrap.channelFactory(DualStackServerSocketChannel::new);
        }
        ChannelFuture bindFuture = bootstrap.bind(bindAddress).awaitUninterruptibly();
        if (!bindFuture.isSuccess()) {
            shutdownResources();
            throw new DnsGatewayApplication.PortInUseException(
                    "DoT", bindAddress.getPort(), bindFuture.cause());
        }
        serverChannel = bindFuture.channel();
        running = true;
    }

    @Override
    public synchronized void stop() {
        running = false;
        if (serverChannel != null) {
            closeServerChannel(serverChannel);
            serverChannel = null;
        }
        shutdownResources();
    }

    @Override
    public InetSocketAddress localAddress() {
        if (serverChannel != null && serverChannel.localAddress() instanceof InetSocketAddress address) {
            return address;
        }
        return bindAddress;
    }

    @Override
    public String protocol() {
        return "DoT";
    }

    public boolean isRunning() {
        return running;
    }

    /** DoT 按 minVersion 启用协议（默认 TLSv1.3）、禁用 ALPN 的 SslContext（纯 Java，无 native 依赖）。 */
    private SslContext buildSslContext() {
        return TlsPolicy.serverContext(tlsMaterial, minTlsVersion, null);
    }

    private void shutdownResources() {
        shutdownGroup(bossGroup);
        bossGroup = null;
        shutdownGroup(workerGroup);
        workerGroup = null;
        if (queryExecutor != null) {
            queryExecutor.shutdown();
            queryExecutor = null;
        }
    }

    /**
     * 关闭服务端 Channel：不在 Netty IO 线程上做阻塞等待，避免与事件循环互相等待造成死锁；
     * 非 IO 线程最多等待 3 秒（SslHandler 的 close_notify 等待已由 TlsPolicy 限制为 1 秒）。
     */
    private static void closeServerChannel(Channel channel) {
        var future = channel.close();
        if (!channel.eventLoop().inEventLoop()) {
            future.awaitUninterruptibly(3, TimeUnit.SECONDS);
        }
    }

    private static void shutdownGroup(EventLoopGroup group) {
        if (group == null) {
            return;
        }
        var future = group.shutdownGracefully(0, 3, TimeUnit.SECONDS);
        if (!group.next().inEventLoop()) {
            future.awaitUninterruptibly(3, TimeUnit.SECONDS);
        }
    }

    /** 空闲超时关闭：防止客户端建立 TLS 连接后长期不查询占用连接资源。 */
    private static final class IdleCloserHandler extends ChannelInboundHandlerAdapter {

        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof IdleStateEvent) {
                ctx.close();
                return;
            }
            super.userEventTriggered(ctx, evt);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            SecureTransportLog.connectionIssue("DoT", ctx.channel(), cause);
            ctx.close();
        }
    }

    /**
     * DNS 帧适配器：入站为 TLS 解密并按 2 字节长度前缀分帧后的裸 DNS 报文，
     * 交给共享 {@link DnsServerHandler} 处理（在虚拟线程执行避免阻塞 IO 线程）；
     * 出站响应经 LengthFieldPrepender 自动补长度前缀后由 SslHandler 加密发出。
     */
    private static final class DoTQueryHandler extends SimpleChannelInboundHandler<ByteBuf> {

        private final DnsServerHandler handler;
        private final ExecutorService executor;
        private final ConnectionsTracker connections;
        private final PredictiveVirtualThreadGuard guard;
        private final AtomicLong rejectedQueries;

        DoTQueryHandler(DnsServerHandler handler, ExecutorService executor,
                        ConnectionsTracker connections, PredictiveVirtualThreadGuard guard,
                        AtomicLong rejectedQueries) {
            this.handler = handler;
            this.executor = executor;
            this.connections = connections;
            this.guard = guard;
            this.rejectedQueries = rejectedQueries;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) throws Exception {
            if (connections != null) {
                connections.open("DoT");
            }
            super.channelActive(ctx);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            if (connections != null) {
                connections.close("DoT");
            }
            super.channelInactive(ctx);
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, ByteBuf frame) {
            int readable = frame.readableBytes();
            if (readable == 0 || readable > MAX_MESSAGE_LENGTH) {
                SecureTransportLog.protocolViolation("DoT", ctx.channel(),
                        "DNS 帧长度非法: " + readable);
                ctx.close();
                return;
            }
            byte[] payload = new byte[readable];
            frame.readBytes(payload);
            InetSocketAddress client = (InetSocketAddress) ctx.channel().remoteAddress();
            Runnable task = () -> {
                byte[] encoded = handler.process(payload, client, "DoT");
                // 请求处理完成（无论回包还是丢弃）：切回 Keep-Alive 空闲窗口——
                // fire 必须在 IO 线程执行（此处是虚拟线程），经 executor 派发回事件循环
                ctx.executor().execute(() -> ctx.pipeline().fireUserEventTriggered(
                        AbsoluteTimeoutHandler.REQUEST_COMPLETE_EVENT));
                if (encoded == null) {
                    return;
                }
                if (encoded.length == 0 || encoded.length > MAX_MESSAGE_LENGTH) {
                    ctx.close();
                    return;
                }
                ctx.writeAndFlush(Unpooled.wrappedBuffer(encoded));
            };
            if (guard != null) {
                try {
                    guard.executeTask(task);
                } catch (RejectedExecutionException rejected) {
                    logRejectionThrottled(rejected);
                    byte[] servfail = handler.servfail(payload);
                    if (servfail != null && servfail.length > 0
                            && servfail.length <= MAX_MESSAGE_LENGTH) {
                        ctx.writeAndFlush(Unpooled.wrappedBuffer(servfail));
                    } else {
                        ctx.close();
                    }
                }
            } else {
                executor.execute(task);
            }
        }

        /**
         * 拒绝日志节流：无锁累计计数，每达到 {@value #REJECTED_LOG_INTERVAL} 次才同步写一条 WARN。
         * {@code incrementAndGet()} 返回值全局唯一，并发下也不会出现同阈值重复打印。
         */
        private void logRejectionThrottled(RejectedExecutionException rejected) {
            long total = rejectedQueries.incrementAndGet();
            if (total % REJECTED_LOG_INTERVAL == 0L) {
                System.err.println("[WARN] DoT 预测性闸门已累计拒绝 " + total
                        + " 个请求，最后一次原因: " + rejected.getMessage());
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            SecureTransportLog.connectionIssue("DoT", ctx.channel(), cause);
            ctx.close();
        }
    }
}