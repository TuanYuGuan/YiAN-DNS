package com.example.dns.proxy;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.util.Arrays;

/**
 * UDP 监听：接收查询报文，交给 DnsServerHandler 完成
 * 解析 → DnsExchange 流水线 → 编码，再回写到来源地址。
 * 每个查询在独立虚拟线程中处理。
 */
public final class UdpDnsProxyServer implements DnsProxyServer {

    private final InetSocketAddress bindAddress;
    private final DnsServerHandler handler;
    private volatile boolean running;
    private DatagramSocket socket;
    private Thread acceptThread;

    public UdpDnsProxyServer(InetSocketAddress bindAddress, DnsServerHandler handler) {
        this.bindAddress = bindAddress;
        this.handler = handler;
    }

    @Override
    public void start() throws IOException {
        socket = new DatagramSocket(bindAddress);
        running = true;
        acceptThread = Thread.ofVirtual().name("dns-udp-accept").start(this::acceptLoop);
    }

    @Override
    public void stop() {
        running = false;
        if (socket != null && !socket.isClosed()) {
            socket.close();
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
        return socket == null ? bindAddress : (InetSocketAddress) socket.getLocalSocketAddress();
    }

    private void acceptLoop() {
        byte[] buffer = new byte[4096];
        while (running && !socket.isClosed()) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (IOException e) {
                if (running) {
                    continue;
                }
                break;
            }
            byte[] payload = Arrays.copyOfRange(
                    packet.getData(), packet.getOffset(), packet.getOffset() + packet.getLength());
            InetSocketAddress client = (InetSocketAddress) packet.getSocketAddress();
            Thread.ofVirtual().name("dns-udp-query").start(() -> handle(payload, client));
        }
    }

    private void handle(byte[] payload, InetSocketAddress client) {
        byte[] encoded = handler.process(payload, client, "UDP");
        if (encoded == null || !running || socket.isClosed()) {
            return;
        }
        try {
            DatagramPacket out = new DatagramPacket(encoded, encoded.length, client);
            socket.send(out);
        } catch (IOException e) {
            // 回写失败（客户端不可达等）：忽略
        }
    }
}