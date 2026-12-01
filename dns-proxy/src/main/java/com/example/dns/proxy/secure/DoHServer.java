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
import com.example.dns.proxy.DnsServerHandler;
import com.example.dns.proxy.ListenBinding;
import com.example.dns.proxy.concurrent.PredictiveVirtualThreadGuard;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http2.DefaultHttp2DataFrame;
import io.netty.handler.codec.http2.DefaultHttp2Headers;
import io.netty.handler.codec.http2.DefaultHttp2HeadersFrame;
import io.netty.handler.codec.http2.Http2FrameCodec;
import io.netty.handler.codec.http2.Http2FrameCodecBuilder;
import io.netty.handler.codec.http2.Http2Settings;
import io.netty.handler.codec.http2.Http2Headers;
import io.netty.handler.codec.http2.Http2HeadersFrame;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrame;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import io.netty.util.AttributeKey;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.ssl.SSLEngine;

/**
 * DoH 服务端（RFC 8484）：HTTPS + HTTP/2（ALPN h2），默认端口 443，路径默认 /dns-query。
 * 支持 POST（请求体为 application/dns-message 的裸 DNS 报文）与 GET（?dns= base64url 编码报文）。
 * TLS 走 Netty {@link SslContextBuilder} + JDK SSLProvider（纯 Java，严禁 tcnative/BoringSSL）；
 * 每条 HTTP/2 stream 承载一次查询，查询处理在虚拟线程执行，不阻塞 Netty IO 线程；
 * 空闲连接按超时强制关闭防资源占用。
 */
public final class DoHServer implements SecureDnsServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    private static final int DEFAULT_IDLE_SECONDS = 30;
    private static final String DEFAULT_PATH = "/dns-query";
    private static final String DEFAULT_MIN_TLS_VERSION = "TLSv1.3";
    private static final String DNS_MEDIA_TYPE = "application/dns-message";

    /**
     * 拒绝日志节流间隔：拒绝计数每递增到 10_000 的整数倍才同步写一条 stderr，
     * 防止洪峰下逐条同步 WARN 把云服务器系统盘 I/O 打满。
     */
    private static final long REJECTED_LOG_INTERVAL = 10_000L;
    private static final Set<String> SUPPORTED_ALPN_PROTOCOLS =
            Set.of(ApplicationProtocolNames.HTTP_2, ApplicationProtocolNames.HTTP_1_1);
    private static final AttributeKey<String> ALPN_NO_COMMON_PROTOCOL =
            AttributeKey.valueOf("doh.alpn.noCommonProtocol");
    /**
     * 单条 HTTP/2 连接最大并发流数（RFC 7540 §5.1.2 SETTINGS_MAX_CONCURRENT_STREAMS）：
     * 防止单个连接同时开启无数 Stream 挂起耗尽流表（Slowloris 的 HTTP/2 变体）。
     */
    public static final int DEFAULT_MAX_CONCURRENT_STREAMS = 100;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final String path;
    private final int idleSeconds;
    /**
     * 绝对存活时间（秒，{@code server.maxRequestTime}，默认 10）：单 Stream 从开启到
     * 收齐请求（含 Body）的时限，超时 RST_STREAM 该流但不关闭整条 HTTP/2 连接。
     */
    private final int maxRequestSeconds;
    /** 连接准入闸门（单 IP/全局并发限流）；null 时跳过频控（测试/嵌入兼容）。 */
    private final ConnectionGuard connectionGuard;
    private final ConnectionsTracker connections;
    private final PredictiveVirtualThreadGuard guard;
    /** DoH 数据面闸门拒绝累计计数（无锁，跨连接/stream 共享，热路径只递增）。 */
    private final AtomicLong rejectedQueries = new AtomicLong();
    private final String minTlsVersion;

    private volatile boolean running;
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private Channel serverChannel;
    private ExecutorService queryExecutor;

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_PATH, DEFAULT_IDLE_SECONDS, null,
                DEFAULT_MIN_TLS_VERSION);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, null,
                DEFAULT_MIN_TLS_VERSION);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, connections,
                DEFAULT_MIN_TLS_VERSION);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, ConnectionsTracker connections,
                     String minTlsVersion) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, connections, minTlsVersion,
                null);
    }

    /** 默认空闲超时 + 预测性闸门。 */
    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, ConnectionsTracker connections,
                     String minTlsVersion,
                     PredictiveVirtualThreadGuard guard) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, connections,
                minTlsVersion, guard);
    }

    /** Slowloris 防御便捷构造：默认空闲超时 + 流级绝对超时 + 连接准入闸门（生产装配入口）。 */
    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, ConnectionsTracker connections,
                     String minTlsVersion, PredictiveVirtualThreadGuard guard,
                     int maxRequestSeconds, ConnectionGuard connectionGuard) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, connections,
                minTlsVersion, guard, maxRequestSeconds, connectionGuard);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, int idleSeconds,
                     ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, path, idleSeconds, connections, DEFAULT_MIN_TLS_VERSION,
                null);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, int idleSeconds,
                     ConnectionsTracker connections, String minTlsVersion) {
        this(bindAddress, handler, tlsMaterial, path, idleSeconds, connections, minTlsVersion, null);
    }

    /**
     * 全参构造器：guard 非空时每查询先取得预测性许可再创建虚拟线程；
     * guard 为空时保持原有每任务虚拟线程 executor（测试/嵌入兼容）。
     */
    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, int idleSeconds,
                     ConnectionsTracker connections, String minTlsVersion,
                     PredictiveVirtualThreadGuard guard) {
        this(bindAddress, handler, tlsMaterial, path, idleSeconds, connections, minTlsVersion,
                guard, DnsConfig.ServerConfig.DEFAULT_MAX_REQUEST_TIME_SECONDS, null);
    }

    /**
     * Slowloris 防御全参构造器：在预测性闸门之外启用 HTTP/2 流级绝对超时与
     * 连接准入闸门（单 IP/全局并发限流），参数均可注入便于测试。
     *
     * @param maxRequestSeconds 单 Stream 绝对存活时间（秒）；非正数回退默认 10 秒
     * @param connectionGuard   连接准入闸门；null 时跳过频控
     */
    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, int idleSeconds,
                     ConnectionsTracker connections, String minTlsVersion,
                     PredictiveVirtualThreadGuard guard,
                     int maxRequestSeconds, ConnectionGuard connectionGuard) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.path = normalizePath(path);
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
            throw new IllegalStateException("DoH 服务已启动");
        }
        SslContext sslContext = buildSslContext();
        if (guard == null) {
            queryExecutor = Executors.newThreadPerTaskExecutor(
                    Thread.ofVirtual().name("dns-doh-query-", 0).factory());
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
                                // SslHandler 必须位于 pipeline 最前端：最先接触 socket 明文字节完成 TLS 握手与 ALPN 协商。
                                // 自定义 ALPN selector 只选双方都支持的协议；无交集时记录 channel 属性，
                                // 握手后由 ApplicationProtocolNegotiationHandler 记录告警并关闭，避免静默丢弃。
                                .addLast("ssl", newAlpnSslHandler(sslContext, channel))
                                .addLast("tlsLogger", new TlsHandshakeLogger("DoH"))
                                .addLast("connTracker", new ConnectionTrackingHandler(
                                        connections, connectionGuard))
                                .addLast("idle", new IdleStateHandler(idleSeconds, 0, 0))
                                .addLast("idleCloser", new IdleCloserHandler())
                                .addLast(new ApplicationProtocolNegotiationHandler(ApplicationProtocolNames.HTTP_1_1) {
                                    @Override
                                    protected void configurePipeline(ChannelHandlerContext ctx, String protocol) {
                                        if (ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                            // maxConcurrentStreams：服务端 SETTINGS 显式限制单连接
                                            // 并发流数（默认 100），杜绝单连接无限开流挂起
                                            ctx.pipeline().addLast("http2",
                                                    Http2FrameCodecBuilder.forServer()
                                                            .initialSettings(Http2Settings.defaultSettings()
                                                                    .maxConcurrentStreams(DEFAULT_MAX_CONCURRENT_STREAMS))
                                                            .build());
                                            ctx.pipeline().addLast("multiplex", new Http2MultiplexHandler(
                                                    new ChannelInitializer<Channel>() {
                                                        @Override
                                                        protected void initChannel(Channel streamChannel) {
                                                            streamChannel.pipeline().addLast(
                                                                    new DoHStreamHandler(handler, path,
                                                                            queryExecutor, guard,
                                                                            rejectedQueries,
                                                                            maxRequestSeconds * 1000L,
                                                                            connectionGuard));
                                                        }
                                                    }));
                                            // 连接级 HTTP/2 异常（如 preface 非法）记录限流日志后关闭，避免 Netty 尾部堆栈刷屏
                                            ctx.pipeline().addLast("h2ExceptionLogger",
                                                    new ConnectionExceptionHandler("DoH"));
                                            return;
                                        }
                                        if (protocol == null || ApplicationProtocolNames.HTTP_1_1.equals(protocol)) {
                                            String noCommonProtocol = ctx.channel().attr(ALPN_NO_COMMON_PROTOCOL).get();
                                            if (noCommonProtocol != null) {
                                                SecureTransportLog.alpnMismatch("DoH", ctx.channel(),
                                                        "客户端提供 [" + noCommonProtocol
                                                                + "]，服务端仅支持 h2/http/1.1");
                                                ctx.close();
                                                return;
                                            }
                                            // HTTP/1.1（含未协商 ALPN 的客户端）：RFC 8484 允许 HTTP/1.1 与 HTTP/2
                                            ctx.pipeline().addLast(new HttpServerCodec());
                                            ctx.pipeline().addLast(new HttpObjectAggregator(MAX_MESSAGE_LENGTH + 8192));
                                            // MiMO 二阶修复：HTTP/1.1 绝对超时守卫。挂载点说明：
                                            // ①必须在 HttpObjectAggregator 之后——只有聚合完成的
                                            //   完整请求才会传播到本守卫，半截 Header 不会触发任何
                                            //   窗口重置，10 秒内发不完 Headers 即 ctx.close()
                                            //   （堵死"半截 Header 挂死连接"，IdleStateHandler 30s
                                            //   空闲语义无法覆盖该攻击）；挂载发生在 TLS/ALPN 协商
                                            //   完成之后（configurePipeline 回调），弱网下的正常握手
                                            //   绝不被误杀（任务红线达成）；
                                            // ②HTTP/2 路径不需要本守卫：DoHStreamHandler 的流级
                                            //   绝对超时（10s，流开启即计时，Headers 迟到同样 RST）
                                            //   已覆盖，且 Netty 约束 Http2MultiplexHandler 必须紧跟
                                            //   Http2FrameCodec，连接级无法插入感知流帧的 handler；
                                            // ③guard 传 null：连接级准入由上游 ConnectionTrackingHandler
                                            //   统一管理，避免重复计数。
                                            ctx.pipeline().addLast("h1AbsoluteTimeout",
                                                    new AbsoluteTimeoutHandler("DoH-H1",
                                                            maxRequestSeconds * 1000L,
                                                            AbsoluteTimeoutHandler.DEFAULT_FRAME_GAP_MILLIS,
                                                            null));
                                            ctx.pipeline().addLast(new DoHHttp1Handler(handler, path, queryExecutor, guard,
                                                    rejectedQueries));
                                            return;
                                        }
                                        // 服务端 selector 只选择双方都支持的协议，此处为防御性兜底：不再静默回落 HTTP/1.1
                                        SecureTransportLog.alpnMismatch("DoH", ctx.channel(),
                                                "协商到不支持的协议 [" + protocol + "]");
                                        ctx.close();
                                    }
                                });
                    }
                });
        // IPv6 监听（含 [::] 通配）：与 DoT 同一策略——Netty NIO 的 ChannelOption 不含 IPV6_V6ONLY，
        // 改用子类 channel 在构造期（bind 之前）对底层 ServerSocket 设置 IPV6_V6ONLY=false；
        // OpenJ9 等无该选项的 JDK 跳过，退回 OS 默认语义。
        if (ListenBinding.isIpv6(bindAddress) && ListenBinding.isV6OnlyOptionSupported()) {
            bootstrap.channelFactory(DualStackServerSocketChannel::new);
        }
        ChannelFuture bindFuture = bootstrap.bind(bindAddress).awaitUninterruptibly();
        if (!bindFuture.isSuccess()) {
            shutdownResources();
            throw new DnsGatewayApplication.PortInUseException(
                    "DoH", bindAddress.getPort(), bindFuture.cause());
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
        return "DoH";
    }

    public boolean isRunning() {
        return running;
    }

    /** JDK 提供者的 SslContext：按 minVersion（默认 TLSv1.3）启用至 TLSv1.3 + 现代套件。
     *  ALPN 协议选择由 {@link #newAlpnSslHandler(SslContext, SocketChannel)} 中的 selector 完成；
     *  客户端未提供 ALPN 时 NO_ADVERTISE 不回扩展，由 pipeline 回落到 HTTP/1.1。 */
    private SslContext buildSslContext() {
        return TlsPolicy.serverContext(tlsMaterial, minTlsVersion,
                new ApplicationProtocolConfig(
                ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                ApplicationProtocolNames.HTTP_2,
                ApplicationProtocolNames.HTTP_1_1));
    }

    /** 创建 SslHandler 并安装显式 ALPN selector：只接受双方都支持的协议。 */
    private static SslHandler newAlpnSslHandler(SslContext sslContext, SocketChannel channel) {
        SSLEngine engine = sslContext.newEngine(channel.alloc());
        engine.setUseClientMode(false);
        // 会话缓存已由 TlsPolicy 限制为 1 条/1 秒且关闭 TLS1.3 ticket；此处仅安装 ALPN selector。
        engine.setHandshakeApplicationProtocolSelector(
                (ignored, offeredProtocols) -> selectAlpnProtocol(channel, offeredProtocols));
        return TlsPolicy.configureServerHandler(new SslHandler(engine), "DoH");
    }

    /**
     * 选择双方都支持的 ALPN 协议（按客户端偏好顺序）；客户端未提供 ALPN 时返回 null（回落 HTTP/1.1），
     * 完全不匹配时返回 null 并记录客户端协议列表，交给 pipeline 记录告警并关闭连接。
     */
    private static String selectAlpnProtocol(SocketChannel channel, List<String> offeredProtocols) {
        if (offeredProtocols == null || offeredProtocols.isEmpty()) {
            return null;
        }
        for (String protocol : offeredProtocols) {
            if (SUPPORTED_ALPN_PROTOCOLS.contains(protocol)) {
                return protocol;
            }
        }
        channel.attr(ALPN_NO_COMMON_PROTOCOL).set(String.join(",", offeredProtocols));
        return null;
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

    /** 不在 Netty IO 线程上阻塞等待关闭，避免事件循环与关闭路径互相等待。 */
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

    /** 路径规范化：去空白、补前导斜杠，空则回落默认 /dns-query。 */
    private static String normalizePath(String rawPath) {
        String normalized = rawPath == null ? "" : rawPath.trim();
        if (normalized.isEmpty()) {
            return DEFAULT_PATH;
        }
        return normalized.startsWith("/") ? normalized : "/" + normalized;
    }

    /** 空闲超时关闭：防止客户端建立 TLS/HTTP2 连接后长期不查询占用连接资源。 */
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
            SecureTransportLog.connectionIssue("DoH", ctx.channel(), cause);
            ctx.close();
        }
    }

    /** 连接级异常统一记录后关闭，避免 Netty 未处理异常堆栈刷屏。 */
    private static final class ConnectionExceptionHandler extends ChannelInboundHandlerAdapter {

        private final String transport;

        ConnectionExceptionHandler(String transport) {
            this.transport = transport;
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            SecureTransportLog.connectionIssue(transport, ctx.channel(), cause);
            ctx.close();
        }
    }

    /** TCP 连接级活跃数追踪 + 连接准入闸门：channelActive/Inactive 对应一条客户端 TLS 连接的开与关。 */
    private static final class ConnectionTrackingHandler extends ChannelInboundHandlerAdapter {

        private final ConnectionsTracker connections;
        private final ConnectionGuard connectionGuard;

        ConnectionTrackingHandler(ConnectionsTracker connections, ConnectionGuard connectionGuard) {
            this.connections = connections;
            this.connectionGuard = connectionGuard;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) throws Exception {
            // 连接准入闸门：单 IP/全局超限拒绝——不向下游传播 active，
            // 下游连接计数不登记，随 ctx.close() 直接回收
            if (connectionGuard != null
                    && ctx.channel().remoteAddress() instanceof InetSocketAddress address) {
                if (!connectionGuard.tryAccept(address.getAddress().getHostAddress(), "DoH")) {
                    ctx.close();
                    return;
                }
            }
            if (connections != null) {
                connections.open("DoH");
            }
            super.channelActive(ctx);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            if (connections != null) {
                connections.close("DoH");
            }
            if (connectionGuard != null
                    && ctx.channel().remoteAddress() instanceof InetSocketAddress address) {
                connectionGuard.release(address.getAddress().getHostAddress());
            }
            super.channelInactive(ctx);
        }
    }

    /**
     * 单条 HTTP/2 stream 的 DoH 适配器：每 stream 一次查询。
     * POST 收齐 application/dns-message 请求体后处理；GET 解析 ?dns= base64url 参数后处理；
     * 查询在虚拟线程执行，响应以 HTTP/2 headers + data 帧回写本 stream。
     * 被链路丢弃的查询（handler 返回 null）以 204 No Content 表达。
     */
    private static final class DoHStreamHandler extends SimpleChannelInboundHandler<Http2StreamFrame> {

        private final DnsServerHandler handler;
        private final String path;
        private final ExecutorService executor;
        private final PredictiveVirtualThreadGuard guard;
        private final AtomicLong rejectedQueries;
        /** 单 Stream 绝对存活时间（毫秒）：超时 RST_STREAM 该流，连接保留。 */
        private final long maxRequestMillis;
        private final ConnectionGuard connectionGuard;

        /** 流级绝对超时任务：Netty 原生 schedule，绝不 Thread.sleep 轮询。 */
        private ScheduledFuture<?> streamKillTask;
        private String clientIp;

        private boolean bodyExpected;
        private boolean completed;
        private ByteBuf bodyBuffer;

        DoHStreamHandler(DnsServerHandler handler, String path, ExecutorService executor,
                         PredictiveVirtualThreadGuard guard, AtomicLong rejectedQueries,
                         long maxRequestMillis, ConnectionGuard connectionGuard) {
            this.handler = handler;
            this.path = path;
            this.executor = executor;
            this.guard = guard;
            this.rejectedQueries = rejectedQueries;
            this.maxRequestMillis = maxRequestMillis;
            this.connectionGuard = connectionGuard;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) throws Exception {
            // 流开启即进入绝对存活窗口：10 秒内必须收齐完整请求（含 Body），
            // 否则 RST_STREAM 该流——不关闭整条 HTTP/2 连接（不误杀正常浏览器）
            if (ctx.channel().parent() != null
                    && ctx.channel().parent().remoteAddress() instanceof InetSocketAddress address) {
                clientIp = address.getAddress().getHostAddress();
            }
            scheduleStreamKill(ctx);
            super.channelActive(ctx);
        }

        /** 开启（或重置）本流的绝对超时窗口。 */
        private void scheduleStreamKill(ChannelHandlerContext ctx) {
            cancelStreamTimeout();
            streamKillTask = ctx.executor().schedule(
                    () -> killStream(ctx), maxRequestMillis, TimeUnit.MILLISECONDS);
        }

        private void cancelStreamTimeout() {
            if (streamKillTask != null) {
                streamKillTask.cancel(false);
                streamKillTask = null;
            }
        }

        /** 流级绝对超时命中：RST_STREAM（关闭 stream channel 由 Http2MultiplexHandler 转为 RST），连接不断。 */
        private void killStream(ChannelHandlerContext ctx) {
            if (completed) {
                return;
            }
            if (connectionGuard != null) {
                connectionGuard.slowlorisKilled(clientIp, "DoH",
                        maxRequestMillis / 1000 + " 秒内未收齐请求（流级绝对超时）");
            }
            ctx.close();
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, Http2StreamFrame frame) {
            if (completed) {
                return;
            }
            if (frame instanceof Http2HeadersFrame headersFrame) {
                onHeaders(ctx, headersFrame);
                return;
            }
            if (frame instanceof io.netty.handler.codec.http2.Http2DataFrame dataFrame) {
                onData(ctx, dataFrame);
            }
        }

        private void onHeaders(ChannelHandlerContext ctx, Http2HeadersFrame frame) {

            Http2Headers headers = frame.headers();
            CharSequence methodSequence = headers.method();
            CharSequence pathSequence = headers.path();
            if (methodSequence == null || pathSequence == null) {
                completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                return;
            }
            String method = methodSequence.toString();
            String rawPath = pathSequence.toString();
            String pathOnly = stripQuery(rawPath);
            if (!path.equals(pathOnly)) {
                completeWithStatus(ctx, HttpResponseStatus.NOT_FOUND);
                return;
            }
            if ("GET".equalsIgnoreCase(method)) {
                byte[] query = decodeGetQuery(rawPath);
                if (query == null || query.length == 0 || query.length > MAX_MESSAGE_LENGTH) {
                    completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                    return;
                }
                if (!frame.isEndStream()) {
                    completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                    return;
                }
                processQuery(ctx, query);
                return;
            }
            if ("POST".equalsIgnoreCase(method)) {
                String contentType = headerValue(headers, HttpHeaderNames.CONTENT_TYPE);
                if (contentType == null
                        || !contentType.toLowerCase(Locale.ROOT).startsWith(DNS_MEDIA_TYPE)) {
                    completeWithStatus(ctx, HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE);
                    return;
                }
                if (frame.isEndStream()) {
                    completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                    return;
                }
                bodyExpected = true;
                bodyBuffer = ctx.alloc().buffer(MAX_MESSAGE_LENGTH);
                return;
            }
            completeWithStatus(ctx, HttpResponseStatus.METHOD_NOT_ALLOWED);
        }

        private void onData(ChannelHandlerContext ctx, io.netty.handler.codec.http2.Http2DataFrame frame) {
            if (!bodyExpected || bodyBuffer == null) {
                completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                return;
            }
            if (bodyBuffer.readableBytes() + frame.content().readableBytes() > MAX_MESSAGE_LENGTH) {
                completeWithStatus(ctx, HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE);
                return;
            }
            bodyBuffer.writeBytes(frame.content());
            if (!frame.isEndStream()) {
                return;
            }
            int readable = bodyBuffer.readableBytes();
            if (readable == 0) {
                completeWithStatus(ctx, HttpResponseStatus.BAD_REQUEST);
                return;
            }
            byte[] payload = new byte[readable];
            bodyBuffer.readBytes(payload);
            bodyBuffer.release();
            bodyBuffer = null;
            processQuery(ctx, payload);
        }

        /** 查询在虚拟线程执行避免阻塞 IO 线程，完成后回写本 stream。 */
        private void processQuery(ChannelHandlerContext ctx, byte[] payload) {
            InetSocketAddress client = (InetSocketAddress) ctx.channel().parent().remoteAddress();
            Runnable task = () -> {
                byte[] encoded;
                try {
                    encoded = handler.process(payload, client, "DoH");
                } catch (RuntimeException e) {
                    if (ctx.channel().isActive()) {
                        completeWithStatus(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR);
                    }
                    return;
                }
                if (ctx.channel().isActive()) {
                    writeDnsResponse(ctx, encoded);
                }
            };
            if (guard != null) {
                try {
                    guard.executeTask(task);
                } catch (RejectedExecutionException rejected) {
                    logRejectionThrottled(rejected);
                    if (ctx.channel().isActive()) {
                        writeDnsResponse(ctx, handler.servfail(payload));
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
                System.err.println("[WARN] DoH 预测性闸门已累计拒绝 " + total
                        + " 个请求，最后一次原因: " + rejected.getMessage());
            }
        }

        private void writeDnsResponse(ChannelHandlerContext ctx, byte[] encoded) {
            if (encoded == null) {
                completeWithStatus(ctx, HttpResponseStatus.NO_CONTENT);
                return;
            }
            if (encoded.length == 0 || encoded.length > MAX_MESSAGE_LENGTH) {
                completeWithStatus(ctx, HttpResponseStatus.INTERNAL_SERVER_ERROR);
                return;
            }
            completed = true;
            cancelStreamTimeout();
            Http2Headers headers = new DefaultHttp2Headers()
                    .status(HttpResponseStatus.OK.codeAsText())
                    .set(HttpHeaderNames.CONTENT_TYPE, DNS_MEDIA_TYPE)
                    .set(HttpHeaderNames.CONTENT_LENGTH, String.valueOf(encoded.length));
            ctx.writeAndFlush(new DefaultHttp2HeadersFrame(headers, false));
            ctx.writeAndFlush(new DefaultHttp2DataFrame(
                    Unpooled.wrappedBuffer(encoded), true));
        }

        private void completeWithStatus(ChannelHandlerContext ctx, HttpResponseStatus status) {
            completed = true;
            cancelStreamTimeout();
            Http2Headers headers = new DefaultHttp2Headers()
                    .status(status.codeAsText())
                    .set(HttpHeaderNames.CONTENT_LENGTH, "0");
            ctx.writeAndFlush(new DefaultHttp2HeadersFrame(headers, true));
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            cancelStreamTimeout();
            releaseBody();
            super.channelInactive(ctx);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            releaseBody();
            SecureTransportLog.connectionIssue("DoH", ctx.channel(), cause);
            ctx.close();
        }

        private void releaseBody() {
            if (bodyBuffer != null) {
                bodyBuffer.release();
                bodyBuffer = null;
            }
        }
    }

    /**
     * HTTP/1.1 兼容适配器（RFC 8484 允许 HTTP/1.1）：与 h2 路径相同的 POST/GET 处理逻辑。
     * FullHttpRequest 由 HttpObjectAggregator 聚合；查询在虚拟线程执行，回写后按 keep-alive 决定连接去留。
     */
    private static final class DoHHttp1Handler extends SimpleChannelInboundHandler<FullHttpRequest> {

        private final DnsServerHandler handler;
        private final String path;
        private final ExecutorService executor;
        private final PredictiveVirtualThreadGuard guard;
        private final AtomicLong rejectedQueries;

        DoHHttp1Handler(DnsServerHandler handler, String path, ExecutorService executor,
                        PredictiveVirtualThreadGuard guard, AtomicLong rejectedQueries) {
            this.handler = handler;
            this.path = path;
            this.executor = executor;
            this.guard = guard;
            this.rejectedQueries = rejectedQueries;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) {
            String uri = request.uri();
            if (!path.equals(stripQuery(uri))) {
                write(ctx, HttpUtil.isKeepAlive(request), HttpResponseStatus.NOT_FOUND, null);
                return;
            }
            if (HttpMethod.GET.equals(request.method())) {
                byte[] query = decodeGetQuery(uri);
                if (query == null || query.length == 0 || query.length > MAX_MESSAGE_LENGTH) {
                    write(ctx, HttpUtil.isKeepAlive(request), HttpResponseStatus.BAD_REQUEST, null);
                    return;
                }
                process(ctx, request, query);
                return;
            }
            if (HttpMethod.POST.equals(request.method())) {
                String contentType = request.headers().get(HttpHeaderNames.CONTENT_TYPE);
                if (contentType == null
                        || !contentType.toLowerCase(Locale.ROOT).startsWith(DNS_MEDIA_TYPE)) {
                    write(ctx, HttpUtil.isKeepAlive(request),
                            HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE, null);
                    return;
                }
                int length = request.content().readableBytes();
                if (length == 0 || length > MAX_MESSAGE_LENGTH) {
                    write(ctx, HttpUtil.isKeepAlive(request), HttpResponseStatus.BAD_REQUEST, null);
                    return;
                }
                byte[] payload = new byte[length];
                request.content().readBytes(payload);
                process(ctx, request, payload);
                return;
            }
            write(ctx, HttpUtil.isKeepAlive(request), HttpResponseStatus.METHOD_NOT_ALLOWED, null);
        }

        private void process(ChannelHandlerContext ctx, FullHttpRequest request, byte[] payload) {
            InetSocketAddress client = (InetSocketAddress) ctx.channel().remoteAddress();
            boolean keepAlive = HttpUtil.isKeepAlive(request);
            Runnable task = () -> {
                byte[] encoded;
                try {
                    encoded = handler.process(payload, client, "DoH");
                } catch (RuntimeException e) {
                    if (ctx.channel().isActive()) {
                        write(ctx, keepAlive, HttpResponseStatus.INTERNAL_SERVER_ERROR, null);
                    }
                    return;
                }
                if (!ctx.channel().isActive()) {
                    return;
                }
                if (encoded == null) {
                    write(ctx, keepAlive, HttpResponseStatus.NO_CONTENT, null);
                    return;
                }
                if (encoded.length == 0 || encoded.length > MAX_MESSAGE_LENGTH) {
                    write(ctx, keepAlive, HttpResponseStatus.INTERNAL_SERVER_ERROR, null);
                    return;
                }
                write(ctx, keepAlive, HttpResponseStatus.OK, encoded);
            };
            if (guard != null) {
                try {
                    guard.executeTask(task);
                } catch (RejectedExecutionException rejected) {
                    logRejectionThrottled(rejected);
                    if (ctx.channel().isActive()) {
                        write(ctx, keepAlive, HttpResponseStatus.OK, handler.servfail(payload));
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
                System.err.println("[WARN] DoH(HTTP/1.1) 预测性闸门已累计拒绝 " + total
                        + " 个请求，最后一次原因: " + rejected.getMessage());
            }
        }

        /** 在虚拟线程或 IO 线程写回；body 为 null 表示空响应。 */
        private static void write(ChannelHandlerContext ctx, boolean keepAlive,
                                  HttpResponseStatus status, byte[] body) {
            FullHttpResponse response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1, status,
                    body == null ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(body));
            if (body != null) {
                response.headers().set(HttpHeaderNames.CONTENT_TYPE, DNS_MEDIA_TYPE);
                response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, body.length);
            } else {
                response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, 0);
            }
            response.headers().set(HttpHeaderNames.CONNECTION,
                    keepAlive ? HttpHeaderValues.KEEP_ALIVE : HttpHeaderValues.CLOSE);
            ChannelFuture future = ctx.writeAndFlush(response);
            if (!keepAlive) {
                future.addListener(ChannelFutureListener.CLOSE);
            }
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            SecureTransportLog.connectionIssue("DoH", ctx.channel(), cause);
            ctx.close();
        }
    }

    /** 取 :path 中查询串里 dns= 参数的 base64url 值并解码为裸 DNS 报文；非法或缺失返回 null。 */
    private static byte[] decodeGetQuery(String rawPath) {
        int questionMark = rawPath.indexOf('?');
        if (questionMark < 0) {
            return null;
        }
        String queryString = rawPath.substring(questionMark + 1);
        for (String pair : queryString.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0 && "dns".equals(pair.substring(0, equals))) {
                try {
                    return Base64.getUrlDecoder().decode(pair.substring(equals + 1));
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }
        }
        return null;
    }

    private static String stripQuery(String rawPath) {
        int questionMark = rawPath.indexOf('?');
        return questionMark < 0 ? rawPath : rawPath.substring(0, questionMark);
    }

    private static String headerValue(Http2Headers headers, CharSequence name) {
        CharSequence value = headers.get(name);
        return value == null ? null : value.toString();
    }
}