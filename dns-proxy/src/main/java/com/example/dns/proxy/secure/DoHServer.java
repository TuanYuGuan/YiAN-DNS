package com.example.dns.proxy.secure;

import com.example.dns.metrics.ConnectionsTracker;
import com.example.dns.proxy.DnsGatewayApplication;
import com.example.dns.proxy.DnsServerHandler;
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
import io.netty.handler.codec.http2.Http2Headers;
import io.netty.handler.codec.http2.Http2HeadersFrame;
import io.netty.handler.codec.http2.Http2MultiplexHandler;
import io.netty.handler.codec.http2.Http2StreamFrame;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ApplicationProtocolNegotiationHandler;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;

import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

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
    private static final String DNS_MEDIA_TYPE = "application/dns-message";

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final TlsMaterial tlsMaterial;
    private final String path;
    private final int idleSeconds;
    private final ConnectionsTracker connections;

    private volatile boolean running;
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private Channel serverChannel;
    private ExecutorService queryExecutor;

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler, TlsMaterial tlsMaterial) {
        this(bindAddress, handler, tlsMaterial, DEFAULT_PATH, DEFAULT_IDLE_SECONDS, null);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, null);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, ConnectionsTracker connections) {
        this(bindAddress, handler, tlsMaterial, path, DEFAULT_IDLE_SECONDS, connections);
    }

    public DoHServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                     TlsMaterial tlsMaterial, String path, int idleSeconds,
                     ConnectionsTracker connections) {
        this.bindAddress = Objects.requireNonNull(bindAddress, "bindAddress");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.tlsMaterial = Objects.requireNonNull(tlsMaterial, "tlsMaterial");
        this.path = normalizePath(path);
        this.idleSeconds = idleSeconds <= 0 ? DEFAULT_IDLE_SECONDS : idleSeconds;
        this.connections = connections;
    }

    @Override
    public synchronized void start() {
        if (running) {
            throw new IllegalStateException("DoH 服务已启动");
        }
        SslContext sslContext = buildSslContext();
        queryExecutor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("dns-doh-query-", 0).factory());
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
                                // SslHandler 必须位于 pipeline 最前端：最先接触 socket 明文字节完成 TLS 握手与 ALPN 协商
                                .addLast("ssl", sslContext.newHandler(channel.alloc()))
                                .addLast("connTracker", new ConnectionTrackingHandler(connections))
                                .addLast("idle", new IdleStateHandler(idleSeconds, 0, 0))
                                .addLast("idleCloser", new IdleCloserHandler())
                                .addLast(new ApplicationProtocolNegotiationHandler(ApplicationProtocolNames.HTTP_1_1) {
                                    @Override
                                    protected void configurePipeline(ChannelHandlerContext ctx, String protocol) {
                                        if (ApplicationProtocolNames.HTTP_2.equals(protocol)) {
                                            ctx.pipeline().addLast("http2",
                                                    Http2FrameCodecBuilder.forServer().build());
                                            ctx.pipeline().addLast("multiplex", new Http2MultiplexHandler(
                                                    new ChannelInitializer<Channel>() {
                                                        @Override
                                                        protected void initChannel(Channel streamChannel) {
                                                            streamChannel.pipeline().addLast(
                                                                    new DoHStreamHandler(handler, path, queryExecutor));
                                                        }
                                                    }));
                                            return;
                                        }
                                        // HTTP/1.1（含未协商 ALPN 的客户端）：RFC 8484 允许 HTTP/1.1 与 HTTP/2
                                        ctx.pipeline().addLast(new HttpServerCodec());
                                        ctx.pipeline().addLast(new HttpObjectAggregator(MAX_MESSAGE_LENGTH + 8192));
                                        ctx.pipeline().addLast(new DoHHttp1Handler(handler, path, queryExecutor));
                                    }
                                });
                    }
                });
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
        return "DoH";
    }

    public boolean isRunning() {
        return running;
    }

    /** 以 TlsMaterial 的私钥与证书链构建 JDK 提供者的 SslContext，ALPN 协商 h2 与 http/1.1。 */
    private SslContext buildSslContext() {
        X509Certificate[] chain = tlsMaterial.certificateChain().toArray(X509Certificate[]::new);
        try {
            return SslContextBuilder.forServer(tlsMaterial.privateKey(), chain)
                    .sslProvider(SslProvider.JDK)
                    .applicationProtocolConfig(new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_2,
                            ApplicationProtocolNames.HTTP_1_1))
                    .build();
        } catch (Exception e) {
            throw new TlsMaterialException("构建 DoH SSLContext 失败（请检查证书与私钥）: "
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
            ctx.close();
        }
    }

    /** TCP 连接级活跃数追踪：channelActive/Inactive 对应一条客户端 TLS 连接的开与关。 */
    private static final class ConnectionTrackingHandler extends ChannelInboundHandlerAdapter {

        private final ConnectionsTracker connections;

        ConnectionTrackingHandler(ConnectionsTracker connections) {
            this.connections = connections;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) throws Exception {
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


        private boolean bodyExpected;
        private boolean completed;
        private ByteBuf bodyBuffer;

        DoHStreamHandler(DnsServerHandler handler, String path, ExecutorService executor) {
            this.handler = handler;
            this.path = path;
            this.executor = executor;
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
            executor.execute(() -> {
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
            });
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
            Http2Headers headers = new DefaultHttp2Headers()
                    .status(status.codeAsText())
                    .set(HttpHeaderNames.CONTENT_LENGTH, "0");
            ctx.writeAndFlush(new DefaultHttp2HeadersFrame(headers, true));
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            releaseBody();
            super.channelInactive(ctx);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            releaseBody();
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

        DoHHttp1Handler(DnsServerHandler handler, String path, ExecutorService executor) {
            this.handler = handler;
            this.path = path;
            this.executor = executor;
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
            executor.execute(() -> {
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
            });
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