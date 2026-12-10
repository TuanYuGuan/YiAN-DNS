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
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Objects;

/**
 * YiAN-Link 上游传输通道（客户端侧）：短连接请求-应答，与服务端
 * {@code YiANLinkServer.handleConnection} 严格镜像——
 * {@code [4B Length][12B IV][密文+16B Tag]} 帧协议、AES-256-GCM、
 * 明文头 {@code [4B 时间戳][4B StreamId]}，编解码与防重放（±60s）复用
 * {@link YiANLinkCrypto} 单一实现（双向语义一致）。
 *
 * <p>帧序：发送单个加密帧（StreamId 自增）、读回对端复用该 StreamId 的原路应答帧。
 * 与 UDP/TCP/DoT 上游一致的<b>短连接模型</b>：每次 exchange 新建并关闭连接；
 * 全程单一 deadline，各阶段（连接/写/读头/读体）重设 soTimeout 为该阶段剩余量，
 * 剩余耗尽或半帧断连统一抛 {@link SocketTimeoutException}（协议约定：上游超时
 * 必须该异常，{@code UpstreamForwarder.tryCandidate} 据此计入超时失败样本）。</p>
 *
 * <p>失败语义：帧长非法、Tag 校验失败、应答时间戳超差、应答 StreamId 与请求不符
 * 均转抛 {@link IOException} 并断开连接，由熔断计入失败，不伪造应答。</p>
 *
 * <p>安全：PSK 在构造期从 Base64 文本解析为原始密钥后即丢弃文本；任何异常消息
 * 不回显密钥内容。authority 日志面不含 PSK。</p>
 */
public final class YiANLinkUpstreamTransport implements UpstreamTransport {

    /** 帧头长度字段字节数（大端，值 = 其后帧体字节数）。 */
    private static final int LENGTH_FIELD_BYTES = 4;
    /** 帧体下限：IV + GCM Tag（空 payload 帧也至少 28 字节）。 */
    private static final int MIN_FRAME_BODY_BYTES =
            YiANLinkCrypto.IV_LENGTH + YiANLinkCrypto.TAG_BITS / 8;

    private final InetSocketAddress server;
    private final byte[] psk;

    /**
     * @param server    已解析的远端 YiAN-Link 监听地址
     * @param pskBase64 256 位 Base64 预共享密钥（与对端 {@code yianlink.psk} 一致）
     * @throws IllegalArgumentException psk 缺失 / 非 Base64 / 解码长度不是 32 字节
     */
    public YiANLinkUpstreamTransport(InetSocketAddress server, String pskBase64) {
        this.server = Objects.requireNonNull(server, "server");
        if (pskBase64 == null || pskBase64.isBlank()) {
            throw new IllegalArgumentException(
                    "YiAN-Link 上游必须配置 psk（256 位 Base64 预共享密钥）: " + authority(server));
        }
        try {
            this.psk = YiANLinkCrypto.presharedKey(pskBase64);
        } catch (IllegalArgumentException e) {
            // 不回显密钥内容，仅指明条目与原因
            throw new IllegalArgumentException("YiAN-Link 上游 psk 非法（"
                    + authority(server) + "）: " + e.getMessage(), e);
        }
    }

    @Override
    public String authority() {
        return authority(server);
    }

    private static String authority(InetSocketAddress address) {
        return address.getAddress() == null
                ? address.getHostString() + ":" + address.getPort()
                : address.getAddress().getHostAddress() + ":" + address.getPort();
    }

    @Override
    public byte[] exchange(byte[] query, Duration timeout) throws IOException {
        Objects.requireNonNull(query, "query");
        byte[] requestFrame = YiANLinkCrypto.encrypt(query, psk);
        long deadlineNanos = System.nanoTime() + Math.max(timeout.toNanos(), 1_000_000L);
        try (Socket socket = new Socket()) {
            socket.connect(server, remainingMillis(deadlineNanos));
            socket.setTcpNoDelay(true);

            OutputStream out = socket.getOutputStream();
            socket.setSoTimeout(remainingMillis(deadlineNanos));
            out.write(requestFrame);
            out.flush();

            byte[] responseFrame = readFrame(socket, deadlineNanos);
            YiANLinkCrypto.DecryptedFrame frame;
            try {
                frame = YiANLinkCrypto.decryptFrame(responseFrame, psk);
            } catch (YiANLinkCrypto.CryptoException e) {
                throw new IOException("YiAN-Link 上游应答解密失败: " + authority(), e);
            }
            if (frame == null) {
                throw new IOException("YiAN-Link 上游应答时间戳超出防重放窗口"
                        + "（请校正两端时钟）: " + authority());
            }
            // 从请求帧提取本端 StreamId：服务端契约要求应答复用同一 StreamId
            int requestStreamId = YiANLinkCrypto.decryptFrame(requestFrame, psk).streamId();
            if (frame.streamId() != requestStreamId) {
                throw new IOException("YiAN-Link 上游应答 StreamId 不符: 请求 "
                        + requestStreamId + "，应答 " + frame.streamId());
            }
            return frame.payload();
        } catch (SocketTimeoutException e) {
            throw new SocketTimeoutException("YiAN-Link 上游连接/应答超时: " + authority());
        }
    }

    /** 读一帧完整密文（含 4B 长度头），返回可直接交给 decryptFrame 的字节数组。 */
    private byte[] readFrame(Socket socket, long deadlineNanos) throws IOException {
        InputStream in = socket.getInputStream();
        byte[] header = new byte[LENGTH_FIELD_BYTES];
        readFullyGuarded(socket, in, header, 0, header.length, deadlineNanos);
        int bodyLength = ((header[0] & 0xFF) << 24) | ((header[1] & 0xFF) << 16)
                | ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        if (bodyLength < MIN_FRAME_BODY_BYTES || bodyLength > YiANLinkCrypto.MAX_FRAME_BODY_BYTES) {
            throw new IOException("YiAN-Link 上游帧长非法: " + bodyLength);
        }
        byte[] frame = new byte[LENGTH_FIELD_BYTES + bodyLength];
        System.arraycopy(header, 0, frame, 0, LENGTH_FIELD_BYTES);
        readFullyGuarded(socket, in, frame, LENGTH_FIELD_BYTES, bodyLength, deadlineNanos);
        return frame;
    }

    /**
     * 读满 {@code target[offset, offset+length)}，每轮按剩余截止重设 soTimeout。
     *
     * <p>不能复用 {@code DataInputStream.readFully}：其对 EOF 抛
     * {@link java.io.EOFException}，会丢失「应答超时/不完整」语义导致熔断无法把它
     * 计入超时样本；本实现读回 -1（对端半帧断连）统一按 SocketTimeoutException 抛出。</p>
     */
    private void readFullyGuarded(Socket socket, InputStream in, byte[] target,
                                  int offset, int length, long deadlineNanos) throws IOException {
        int done = 0;
        while (done < length) {
            int remaining = remainingMillis(deadlineNanos);
            if (remaining <= 0) {
                throw new SocketTimeoutException("YiAN-Link 上游应答超时: " + authority());
            }
            socket.setSoTimeout(remaining);
            int n = in.read(target, offset + done, length - done);
            if (n < 0) {
                throw new SocketTimeoutException(
                        "YiAN-Link 上游应答不完整（半帧断连）: " + authority());
            }
            done += n;
        }
    }

    /** deadline 剩余毫秒（钳制到 int 域；非正原样返回，由调用方判定）。 */
    private static int remainingMillis(long deadlineNanos) {
        long remaining = (deadlineNanos - System.nanoTime()) / 1_000_000L;
        if (remaining >= Integer.MAX_VALUE) {
            return Integer.MAX_VALUE - 1;
        }
        return (int) Math.max(remaining, 0);
    }

    @Override
    public void close() {
        // 短连接模型无持久资源
    }
}