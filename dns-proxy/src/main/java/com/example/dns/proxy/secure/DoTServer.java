package com.example.dns.proxy.secure;

import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.proxy.DnsGatewayApplication;
import com.example.dns.proxy.DnsServerHandler;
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

import java.net.InetSocketAddress;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * DoT 服务端（RFC 7858）：TCP + TLS，默认端口 853。
 * TLS 走 Netty {@link SslContextBuilder} + JDK SSLProvider（纯 Java，严禁 tcnative/BoringSSL）；
 * 报文帧格式与明文 TCP 一致（2 字节长度前缀），复用现有 {@link DnsServerHandler} 编解码与查询流水线。
 * TLS 版本固定为 TLSv1.2（不随 server.tls.minVersion 变化），且不启用 ALPN：
 * 即使客户端在 ClientHello 中携带 ALPN 扩展也忽略，服务端不回应任何应用层协议。
 * 查询处理在虚拟线程执行，不阻塞 Netty IO 线程；空闲连接按超时强制关闭防资源占用。
 */
public final class DoTServer implements SecureDnsServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    private static final int DEFAULT_IDLE_SECONDS = 30;
    private static final String DEFAULT_MIN_TLS_VERSION = "TLSv1.2";


    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final int idleSeconds;
    private final ConnectionsTracker connections;

    private final boolean legacyRsaCompat;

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
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, minTlsVersion, false);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections, String minTlsVersion,
                     boolean legacyRsaCompat) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections, minTlsVersion,
                legacyRsaCompat);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, idleSeconds, connections, DEFAULT_MIN_TLS_VERSION, false);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections,
                     String minTlsVersion) {
        this(bindAddress, handler, tlsMaterial, idleSeconds, connections, minTlsVersion, false);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections,
                     String minTlsVersion, boolean legacyRsaCompat) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.idleSeconds = idleSeconds <= 0 ? DEFAULT_IDLE_SECONDS : idleSeconds;
        this.connections = connections;
        // minTlsVersion 参数仅为构造器兼容保留：DoT 实际固定纯 TLSv1.2，兼容开关在 1.2 下始终有效
        this.legacyRsaCompat = legacyRsaCompat;
    }

    @Override
    public synchronized void start() {
        if (running) {
            throw new IllegalStateException("DoT 服务已启动");
        }
        SslContext sslContext = buildSslContext();
        queryExecutor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("dns-dot-query-", 0).factory());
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
                                .addLast("dns", new DoTQueryHandler(handler, queryExecutor, connections));
                    }
                });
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

    /** DoT 固定纯 TLSv1.2、禁用 ALPN 的 SslContext（纯 Java，无 native 依赖）。 */
    private SslContext buildSslContext() {
        return TlsPolicy.tls12OnlyContext(tlsMaterial, legacyRsaCompat, null);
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

        DoTQueryHandler(DnsServerHandler handler, ExecutorService executor, ConnectionsTracker connections) {
            this.handler = handler;
            this.executor = executor;
            this.connections = connections;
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
            executor.execute(() -> {
                byte[] encoded = handler.process(payload, client, "DoT");
                if (encoded == null) {
                    return;
                }
                if (encoded.length == 0 || encoded.length > MAX_MESSAGE_LENGTH) {
                    ctx.close();
                    return;
                }
                ctx.writeAndFlush(Unpooled.wrappedBuffer(encoded));
            });
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            SecureTransportLog.connectionIssue("DoT", ctx.channel(), cause);
            ctx.close();
        }
    }
}