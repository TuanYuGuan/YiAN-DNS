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
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;


import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * DoT 服务端（RFC 7858）：TCP + TLS，默认端口 853。
 * TLS 走 Netty {@link SslContextBuilder} + JDK SSLProvider（纯 Java，严禁 tcnative/BoringSSL）；
 * 报文帧格式与明文 TCP 一致（2 字节长度前缀），复用现有 {@link DnsServerHandler} 编解码与查询流水线。
 * 查询处理在虚拟线程执行，不阻塞 Netty IO 线程；空闲连接按超时强制关闭防资源占用。
 */
public final class DoTServer implements SecureDnsServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;
    private static final int DEFAULT_IDLE_SECONDS = 30;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final int idleSeconds;
    private final ConnectionsTracker connections;

    private volatile boolean running;
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private Channel serverChannel;
    private ExecutorService queryExecutor;

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, null);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_IDLE_SECONDS, connections);
    }

    public DoTServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, int idleSeconds, ConnectionsTracker connections) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.idleSeconds = idleSeconds <= 0 ? DEFAULT_IDLE_SECONDS : idleSeconds;
        this.connections = connections;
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
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel channel) {
                        channel.pipeline()
                                // SslHandler 必须位于 pipeline 最前端：最先接触 socket 明文字节完成 TLS 握手与加解密
                                .addLast("ssl", sslContext.newHandler(channel.alloc()))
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
            serverChannel.close().awaitUninterruptibly(3, TimeUnit.SECONDS);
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

    /** 以 TlsMaterial 的私钥与证书链构建 JDK 提供者的 SslContext（纯 Java 实现，不加载任何 native 库）。 */
    private SslContext buildSslContext() {
        X509Certificate[] chain = tlsMaterial.certificateChain().toArray(X509Certificate[]::new);
        try {
            return SslContextBuilder.forServer(tlsMaterial.privateKey(), chain)
                    .sslProvider(SslProvider.JDK)
                    .build();
        } catch (Exception e) {
            throw new TlsMaterialException("构建 DoT SSLContext 失败（请检查证书与私钥）: "
                    + e.getMessage(), e);
        }
    }

    private void shutdownResources() {
        if (bossGroup != null) {
            bossGroup.shutdownGracefully(0, 3, TimeUnit.SECONDS)
                    .awaitUninterruptibly(3, TimeUnit.SECONDS);
            bossGroup = null;
        }
        if (workerGroup != null) {
            workerGroup.shutdownGracefully(0, 3, TimeUnit.SECONDS)
                    .awaitUninterruptibly(3, TimeUnit.SECONDS);
            workerGroup = null;
        }
        if (queryExecutor != null) {
            queryExecutor.shutdown();
            queryExecutor = null;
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
            ctx.close();
        }
    }
}