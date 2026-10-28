package com.example.dns.proxy;

import com.example.dns.metrics.ConnectionsTracker;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * TCP 监听：RFC 1035 两字节长度前缀分帧，单连接可连续处理多个查询。
 * 每个连接在独立虚拟线程中处理，与 UDP 共用 DnsServerHandler。
 */
public final class TcpDnsProxyServer implements DnsProxyServer {

    private static final int MAX_MESSAGE_LENGTH = 65_535;

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private final ConnectionsTracker connections;
    private final AtomicInteger connectionCount = new AtomicInteger();
    private volatile boolean running;
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler) {
        this(bindAddress, handler, null);
    }

    public TcpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler,
                             ConnectionsTracker connections) {
        this.bindAddress = bindAddress;
        this.handler = handler;
        this.connections = connections;
    }

    @Override
    public void start() throws IOException {
        serverSocket = new ServerSocket();
        serverSocket.bind(bindAddress);
        running = true;
        acceptThread = Thread.ofVirtual().name("dns-tcp-accept").start(this::acceptLoop);
    }

    @Override
    public void stop() {
        running = false;
        if (serverSocket != null && !serverSocket.isClosed()) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
        if (acceptThread != null) {
            acceptThread.interrupt();
            try {
                acceptThread.join(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public InetSocketAddress localAddress() {
        return serverSocket == null ? bindAddress : (InetSocketAddress) serverSocket.getLocalSocketAddress();
    }

    private void acceptLoop() {
        while (running && serverSocket != null && !serverSocket.isClosed()) {
            Socket socket;
            try {
                socket = serverSocket.accept();
            } catch (IOException e) {
                if (running) {
                    continue;
                }
                break;
            }
            int conn = connectionCount.incrementAndGet();
            if (connections != null) {
                connections.open("TCP");
            }
            Thread.ofVirtual().name("dns-tcp-conn-" + conn).start(() -> serve(socket));
        }
    }

    private void serve(Socket socket) {
        InetSocketAddress client = (InetSocketAddress) socket.getRemoteSocketAddress();
        try (socket) {
            socket.setSoTimeout(30_000);
            DataInputStream in = new DataInputStream(socket.getInputStream());
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            while (running && !socket.isClosed()) {
                int length;
                try {
                    length = in.readUnsignedShort();
                } catch (EOFException e) {
                    break;
                }
                if (length == 0 || length > MAX_MESSAGE_LENGTH) {
                    break;
                }
                byte[] payload = new byte[length];
                in.readFully(payload);

                byte[] encoded = handler.process(payload, client, "TCP");
                if (encoded == null) {
                    continue;
                }
                if (encoded.length > MAX_MESSAGE_LENGTH) {
                    break;
                }
                out.writeShort(encoded.length);
                out.write(encoded);
                out.flush();
            }
        } catch (IOException e) {
            // 连接异常/超时：关闭
        } finally {
            if (connections != null) {
                connections.close("TCP");
            }
        }
    }
}